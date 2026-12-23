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
 * What the library received or was given to send is nowhere but in blocks of
 * the caller's allocator (allocator.h): with an allocator that overwrites what
 * it frees, nothing of it is left in the process once the objects have been
 * destroyed.
 *
 * Each case puts a secret through a codec on a thread whose stack is this
 * test's own, so that what the thread left there stays, and then searches the
 * whole process's memory. The secret is kept with a mask over it, and the
 * buffers a case needs it in the clear in are overwritten before the search.
 */

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iterator>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <ghoti.io/http/http.h>

#ifdef __linux__
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace {

#ifdef __linux__

void * (*volatile g_set)(void *, int, size_t) = std::memset;

// ---- An allocator that overwrites what it frees ------------------------------

constexpr size_t kHeader = 16;

void * wiping_malloc(void *, size_t n) {
  auto * p = static_cast<unsigned char *>(std::malloc(kHeader + n));
  if (p == nullptr) {
    return nullptr;
  }
  std::memcpy(p, &n, sizeof n);
  return p + kHeader;
}
void * wiping_calloc(void * ctx, size_t count, size_t size) {
  if (size != 0 && count > SIZE_MAX / size) {
    return nullptr;
  }
  void * p = wiping_malloc(ctx, count * size);
  if (p != nullptr) {
    std::memset(p, 0, count * size);
  }
  return p;
}
size_t size_of(void * p) {
  size_t n;
  std::memcpy(&n, static_cast<unsigned char *>(p) - kHeader, sizeof n);
  return n;
}
void wiping_free(void *, void * p) {
  if (p != nullptr) {
    g_set(p, 0, size_of(p));
    std::free(static_cast<unsigned char *>(p) - kHeader);
  }
}
void * wiping_realloc(void * ctx, void * p, size_t n) {
  void * q = wiping_malloc(ctx, n);
  if (p != nullptr && q != nullptr) {
    std::memcpy(q, p, size_of(p) < n ? size_of(p) : n);
    wiping_free(ctx, p);
  }
  return q;
}

GHTTP_Allocator make_wiping() {
  GHTTP_Allocator a{};
  a.malloc_fn = wiping_malloc;
  a.calloc_fn = wiping_calloc;
  a.realloc_fn = wiping_realloc;
  a.free_fn = wiping_free;
  return a;
}
const GHTTP_Allocator kWiping = make_wiping();

// ---- The secret ----------------------------------------------------------------

constexpr size_t kSecret = 16;
constexpr uint8_t kMask = 0xA5;

/** Sixteen lower-case letters (a field name's), masked. */
struct Secret {
  uint8_t masked[kSecret];
  Secret() {
    std::random_device random;
    for (uint8_t & b : masked) {
      b = static_cast<uint8_t>('a' + random() % 26) ^ kMask;
    }
  }
};

/**
 * @p N octets of any value, masked: for a secret too short to be told by its
 * letters from what memory holds by chance.
 */
template <size_t N> struct Octets {
  uint8_t masked[N];
  Octets() {
    std::random_device random;
    for (uint8_t & b : masked) {
      b = static_cast<uint8_t>(random());
    }
  }
};

/** Octets that may hold the secret in the clear, overwritten at the end. */
class Clear {
public:
  explicit Clear(size_t cap = 1 << 18)
      : cap_(cap), p_(static_cast<uint8_t *>(std::malloc(cap))) {}
  ~Clear() {
    g_set(p_, 0, cap_);
    std::free(p_);
  }
  Clear(const Clear &) = delete;
  Clear & operator=(const Clear &) = delete;

  Clear & octet(unsigned v) {
    if (n_ < cap_) {
      p_[n_++] = static_cast<uint8_t>(v);
    }
    return *this;
  }
  Clear & text(const char * s) {
    while (*s) {
      octet(static_cast<uint8_t>(*s++));
    }
    return *this;
  }
  /** @p n octets of the secret, over and over. */
  Clear & secret(const Secret & s, size_t n = kSecret) {
    for (size_t i = 0; i < n; i++) {
      octet(s.masked[i % kSecret] ^ kMask);
    }
    return *this;
  }
  template <size_t N> Clear & secret(const Octets<N> & s, size_t n = N) {
    for (size_t i = 0; i < n; i++) {
      octet(s.masked[i] ^ kMask);
    }
    return *this;
  }
  Clear & bytes(const void * p, size_t n) {
    for (size_t i = 0; i < n; i++) {
      octet(static_cast<const uint8_t *>(p)[i]);
    }
    return *this;
  }
  /** A client's frame around @p body, masked with a key that hides letters. */
  Clear & client_frame(unsigned first, const Clear & body) {
    static const uint8_t key[4] = {0x91, 0xE2, 0xB3, 0xC4};
    frame_head(first, 0x80, body.size()).bytes(key, 4);
    for (size_t i = 0; i < body.size(); i++) {
      octet(body.data()[i] ^ key[i % 4]);
    }
    return *this;
  }
  Clear & server_frame(unsigned first, const Clear & body) {
    return frame_head(first, 0, body.size()).bytes(body.data(), body.size());
  }
  const uint8_t * data() const { return p_; }
  const char * str() {
    octet(0);
    return reinterpret_cast<const char *>(p_);
  }
  size_t size() const { return n_; }

private:
  Clear & frame_head(unsigned first, unsigned mask, size_t n) {
    octet(first);
    if (n < 126) {
      return octet(mask | static_cast<unsigned>(n));
    }
    EXPECT_LE(n, 65535u);
    return octet(mask | 126).octet(static_cast<unsigned>(n >> 8))
        .octet(static_cast<unsigned>(n));
  }
  size_t cap_;
  uint8_t * p_;
  size_t n_ = 0;
};

// ---- The search ----------------------------------------------------------------

/** Where @p n masked octets stand unmasked in this process's writable memory. */
std::string search(const uint8_t * masked, size_t n) {
  static uint8_t buffer[1 << 20];
  const uintptr_t self = reinterpret_cast<uintptr_t>(buffer);
  std::string found;
  FILE * maps = std::fopen("/proc/self/maps", "r");
  const int mem = open("/proc/self/mem", O_RDONLY);
  if (maps == nullptr || mem < 0) {
    return "the memory could not be read";
  }
  char line[512];
  while (std::fgets(line, sizeof line, maps) != nullptr) {
    unsigned long long from = 0;
    unsigned long long to = 0;
    char mode[8] = "";
    // A sanitizer's shadow is terabytes of address space with none of our
    // octets in it.
    if (std::sscanf(line, "%llx-%llx %7s", &from, &to, mode) != 3
        || mode[0] != 'r' || mode[1] != 'w' || to - from > (1ull << 32)) {
      continue;
    }
    for (unsigned long long at = from; at < to;) {
      const size_t want = to - at < sizeof buffer ? to - at : sizeof buffer;
      const ssize_t got = pread(mem, buffer, want, static_cast<off_t>(at));
      if (got <= 0) {
        break;
      }
      const size_t len = static_cast<size_t>(got);
      for (size_t i = 0; i + n <= len; i++) {
        const uintptr_t here = at + i;
        if ((buffer[i] ^ kMask) != masked[0]
            || (here + n > self && here < self + sizeof buffer)) {
          continue;
        }
        size_t same = 1;
        while (same < n && (buffer[i + same] ^ kMask) == masked[same]) {
          same++;
        }
        if (same == n && found.size() < 1000) {
          char where[64];
          std::snprintf(where, sizeof where, "%llx in ",
              static_cast<unsigned long long>(here));
          found += where + std::string(line);
        }
      }
      if (len < n || at + len >= to) {
        break;
      }
      at += len - (n - 1);
    }
  }
  close(mem);
  std::fclose(maps);
  return found;
}

using Work = std::function<void()>;

/** Calls @p work with what it leaves below what the calls after this one, or a
 *  thread's end, write over. */
__attribute__((noinline)) void call_deep(const Work & work) {
  volatile unsigned char above[1 << 16];
  above[0] = 0;
  above[sizeof above - 1] = 0;
  work();
  above[1] = above[0];
}

/** @p work on a thread of its own whose stack is @p stack. */
bool run_on(void * stack, size_t size, const Work & work) {
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_t thread;
  const bool ran = pthread_attr_setstack(&attr, stack, size) == 0
      && pthread_create(&thread, &attr, [](void * w) -> void * {
           call_deep(*static_cast<const Work *>(w));
           return nullptr;
         }, const_cast<Work *>(&work)) == 0
      && pthread_join(thread, nullptr) == 0;
  pthread_attr_destroy(&attr);
  return ran;
}

/**
 * Do @p work on a thread and say where the @p n octets at @p masked are left
 * when it has ended (and the @p n that are @p apart octets on, @p times times). The stack is this function's, so it is still there to
 * be searched, and no later call has written over it.
 */
std::string left_by(const Work & work, const uint8_t * masked, size_t n,
    size_t apart = 0, size_t times = 1) {
  constexpr size_t kStack = size_t{1} << 23;
  void * stack = mmap(nullptr, kStack, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (stack == MAP_FAILED) {
    return "no stack";
  }
  std::string found = run_on(stack, kStack, work) ? "" : "no thread";
  for (size_t i = 0; i < times; i++) {
    found += search(masked + i * apart, n);
  }
  munmap(stack, kStack);
  return found;
}
std::string left_by(const Work & work, const Secret & s) {
  return left_by(work, s.masked, kSecret);
}

/** Octets that differ from each other in most of their bits. */
constexpr uint8_t kEach[] = {0x5A, 0xC7, 0x39, 0xE4, 0x8B, 0x72, 0xAF, 0x1D};

/**
 * Where on the stack of a thread that did @p work(i) the octet kEach[i] is left,
 * for every i. One octet is everywhere by chance; one that follows kEach is not.
 * (The work is told i, because an argument is left on the stack too.)
 */
std::string follows(const std::function<void(size_t)> & work) {
  constexpr size_t kStack = size_t{1} << 23;
  void * stack = mmap(nullptr, kStack, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (stack == MAP_FAILED) {
    return "no stack";
  }
  const auto * at = static_cast<const uint8_t *>(stack);
  std::vector<uint8_t> each(kStack, 1);
  std::string found;
  for (size_t k = 0; k < std::size(kEach); k++) {
    g_set(stack, 0, kStack);
    if (!run_on(stack, kStack, [&] { work(k); })) {
      found = "no thread";
    }
    for (size_t i = 0; i < kStack; i++) {
      each[i] &= at[i] == kEach[k];
    }
  }
  for (size_t i = 0; i < kStack; i++) {
    if (each[i] && found.size() < 1000) {
      found += std::to_string(kStack - i) + " from the top; ";
    }
  }
  munmap(stack, kStack);
  return found;
}

// ---- The codecs ----------------------------------------------------------------

/** A connection that masks with a key of zeros, so that what it masks is in the clear. */
struct Ws {
  GHTTP_WsConn * c = nullptr;
  explicit Ws(GHTTP_WsRole role, bool deflate = false, uint64_t max_message = 0,
      size_t part = 0) {
    GHTTP_WsLimits limits;
    ghttp_ws_limits_default(&limits);
    if (max_message) {
      limits.max_message_bytes = max_message;
      limits.max_frame_payload = max_message;
    }
    GHTTP_WsNegotiated agreed;
    ghttp_ws_negotiated_default(&agreed);
    agreed.deflate = deflate;
    EXPECT_EQ(ghttp_ws_conn_create(&kWiping, role, &limits, &agreed, &c), GHTTP_OK);
    ghttp_ws_conn_set_random(c, [](void *, void * out, size_t n) {
      std::memset(out, 0, n);
      return GHTTP_OK;
    }, nullptr);
    if (part) {
      EXPECT_EQ(ghttp_ws_conn_set_streaming(c, part), GHTTP_OK);
    }
  }
  ~Ws() { ghttp_ws_conn_destroy(c); }

  /** Feeds in reads of @p step octets; how the last call ended, and what was delivered. */
  GHTTP_Result feed(const Clear & in, size_t step, size_t * delivered) {
    *delivered = 0;
    for (size_t off = 0; off < in.size();) {
      const size_t n = in.size() - off < step ? in.size() - off : step;
      size_t pos = 0;
      for (;;) {
        size_t used = 0;
        GHTTP_WsEvent e;
        const GHTTP_Result r =
            ghttp_ws_conn_feed(c, in.data() + off + pos, n - pos, &used, &e);
        if (r != GHTTP_OK) {
          return r;
        }
        pos += used;
        if (e.type == GHTTP_WS_EVENT_NEED_MORE) {
          break;
        }
        *delivered += e.data_len;
      }
      off += n;
    }
    return GHTTP_OK;
  }
  void output(Clear & to) {
    size_t n = 0;
    const uint8_t * p = ghttp_ws_conn_output(c, &n);
    to.bytes(p, n);
    ghttp_ws_conn_output_consume(c, n);
  }
};

/** What a server is sent when @p message is sent compressed. */
void compressed(const Clear & message, Clear & wire) {
  Ws client(GHTTP_WS_CLIENT, true);
  ASSERT_EQ(ghttp_ws_conn_send_message(client.c, GHTTP_WS_MESSAGE_BINARY,
                message.data(), message.size()),
      GHTTP_OK);
  client.output(wire);
}

/** Octets that do not compress. */
void noise(Clear & to, size_t n, unsigned seed) {
  std::minstd_rand random(seed);
  for (size_t i = 0; i < n; i++) {
    to.octet(static_cast<unsigned>(random() >> 12));
  }
}

class Wiping : public ::testing::Test {
protected:
  void SetUp() override {
    // Valgrind runs this program inside its own process, whose memory is then
    // this one's: its copies of the registers and of freed blocks are found.
    const char * preload = std::getenv("LD_PRELOAD");
    if (preload != nullptr && std::strstr(preload, "vgpreload") != nullptr) {
      GTEST_SKIP() << "Valgrind's own memory would be searched";
    }
  }
};

// ---- The search can see ----------------------------------------------------------

TEST_F(Wiping, TheSearchFindsWhatIsLeftOnTheStackAndTheHeap) {
  const Secret s;
  EXPECT_EQ(left_by([] {}, s), "") << "nothing put it there";
#ifndef __SANITIZE_ADDRESS__  // which may keep such an array off the stack, and unmaps it
  EXPECT_NE(left_by([&] {
    volatile uint8_t piece[512];
    for (size_t i = 0; i < sizeof piece; i++) {
      piece[i] = s.masked[i % kSecret] ^ kMask;
    }
  }, s), "");
#endif
  uint8_t * kept = nullptr;
  EXPECT_NE(left_by([&] {
    kept = static_cast<uint8_t *>(std::malloc(kSecret));
    for (size_t i = 0; i < kSecret; i++) {
      kept[i] = s.masked[i] ^ kMask;
    }
  }, s), "");
  g_set(kept, 0, kSecret);
  std::free(kept);
}

TEST_F(Wiping, TheSearchFindsSecretsAsShortAsAWordHolds) {
  const Octets<8> s;
  for (size_t n : {size_t{8}, size_t{7}}) {
    const uint8_t * masked = s.masked + 8 - n;
    EXPECT_EQ(left_by([] {}, masked, n), "") << "nothing put it there";
    uint8_t * kept = nullptr;
    EXPECT_NE(left_by([&] {
      kept = static_cast<uint8_t *>(std::malloc(8));
      for (size_t i = 0; i < 8; i++) {
        kept[i] = s.masked[i] ^ kMask;
      }
    }, masked, n), "") << n;
    g_set(kept, 0, 8);
    std::free(kept);
  }
}

// ---- WebSocket, received -----------------------------------------------------------

TEST_F(Wiping, AMaskedPayloadIsNotLeft) {
  // Shorter than a piece, a piece and a little (whose last part is short), and
  // many; in one read, and in reads that end inside a piece.
  for (size_t n : {40u, 532u, 48000u}) {
    for (size_t step : {size_t{1} << 20, size_t{700}}) {
      const Secret s;
      EXPECT_EQ(left_by([&] {
        Clear body, wire;
        body.secret(s, n);
        wire.client_frame(0x81, body);
        Ws server(GHTTP_WS_SERVER);
        size_t delivered = 0;
        EXPECT_EQ(server.feed(wire, step, &delivered), GHTTP_OK);
        EXPECT_EQ(delivered, n);
      }, s), "") << n << " in reads of " << step << " [check: wipe-unmask]";
    }
  }
}

TEST_F(Wiping, AMaskedPayloadIsNotLeftWhenTheConnectionFails) {
  const Secret s;
  EXPECT_EQ(left_by([&] {
    Clear body, wire;
    body.secret(s, 300).octet(0xFF).secret(s, 100);
    wire.client_frame(0x81, body);
    Ws server(GHTTP_WS_SERVER);
    size_t delivered = 0;
    EXPECT_EQ(server.feed(wire, wire.size(), &delivered), GHTTP_ERR_CORRUPT);
  }, s), "") << "[check: wipe-unmask-error]";
}

TEST_F(Wiping, AMaskedPayloadIsNotLeftWhenItIsDeliveredInParts) {
  const Secret s;
  EXPECT_EQ(left_by([&] {
    Clear body, wire;
    body.secret(s, 5000);
    wire.client_frame(0x81, body);
    Ws server(GHTTP_WS_SERVER, false, 0, 100);
    size_t delivered = 0;
    EXPECT_EQ(server.feed(wire, wire.size(), &delivered), GHTTP_OK);
    EXPECT_EQ(delivered, 5000u);
  }, s), "");
}

TEST_F(Wiping, ControlFramesAndAnUnmaskedPayloadAreNotLeft) {
  const Secret s;
  EXPECT_EQ(left_by([&] {
    Clear body, reason, wire;
    body.secret(s, 100);
    reason.octet(0x03).octet(0xE8).secret(s, 100);
    wire.client_frame(0x89, body).client_frame(0x8A, body).client_frame(0x88, reason);
    Ws server(GHTTP_WS_SERVER);
    size_t delivered = 0;
    EXPECT_EQ(server.feed(wire, wire.size(), &delivered), GHTTP_OK);
    EXPECT_EQ(delivered, 300u);
  }, s), "");
  EXPECT_EQ(left_by([&] {
    Clear body, wire;
    body.secret(s, 5000);
    wire.server_frame(0x81, body).server_frame(0x89, Clear().secret(s, 100));
    Ws client(GHTTP_WS_CLIENT);
    size_t delivered = 0;
    EXPECT_EQ(client.feed(wire, wire.size(), &delivered), GHTTP_OK);
    EXPECT_EQ(delivered, 5100u);
  }, s), "");
}

TEST_F(Wiping, WhatWasInflatedIsNotLeft) {
  for (size_t n : {40u, 700u, 48000u}) {
    const Secret s;
    EXPECT_EQ(left_by([&] {
      Clear message, wire;
      message.secret(s, n);
      compressed(message, wire);
      Ws server(GHTTP_WS_SERVER, true);
      size_t delivered = 0;
      EXPECT_EQ(server.feed(wire, wire.size(), &delivered), GHTTP_OK);
      EXPECT_EQ(delivered, n);
    }, s), "") << n << " [check: wipe-inflate]";
  }
}

// A match is copied in whole words, so one of nine octets brings the seven that
// follow them in the window, which are not counted as output. The compressor finds
// no match at the very first octet of its input, so the secret is not put there.
TEST_F(Wiping, WhatTheDecompressorWritesPastItsOutputIsNotLeft) {
  for (size_t n : {40u, 3000u}) {
    const Octets<16> s;
    EXPECT_EQ(left_by([&] {
      Clear message, wire;
      message.octet('b').secret(s);
      for (size_t i = 0; i < n; i++) {
        message.octet('a');
      }
      message.secret(s, 9);
      compressed(message, wire);
      Ws server(GHTTP_WS_SERVER, true);
      size_t delivered = 0;
      EXPECT_EQ(server.feed(wire, wire.size(), &delivered), GHTTP_OK);
      EXPECT_EQ(delivered, message.size());
    }, s.masked + 9, 7), "") << n << " [check: wipe-inflate-surplus]";
  }
}

TEST_F(Wiping, WhatWasInflatedIsNotLeftWhenAPartOrALimitStopsIt) {
  const Secret s;
  EXPECT_EQ(left_by([&] {
    Clear message, wire;
    message.secret(s, 20000);
    compressed(message, wire);
    Ws server(GHTTP_WS_SERVER, true, 0, 3000);
    size_t delivered = 0;
    EXPECT_EQ(server.feed(wire, wire.size(), &delivered), GHTTP_OK);
    EXPECT_EQ(delivered, 20000u);
  }, s), "");
  EXPECT_EQ(left_by([&] {
    Clear message, wire;
    message.secret(s, 20000);
    compressed(message, wire);
    Ws server(GHTTP_WS_SERVER, true, 3000);
    size_t delivered = 0;
    EXPECT_EQ(server.feed(wire, wire.size(), &delivered), GHTTP_ERR_LIMIT);
  }, s), "") << "[check: wipe-inflate-error]";
}

TEST_F(Wiping, WhatWasInflatedIsNotLeftWhenTheDataIsCorrupt) {
  const Secret s;
  EXPECT_EQ(left_by([&] {
    // A stored block (RFC 1951 section 3.2.4) and then a block of the type
    // that is reserved, all in one unit of the decompressor's input.
    Clear body, wire;
    body.octet(0).octet(200).octet(0).octet(255 - 200).octet(255).secret(s, 200);
    body.octet(0x06);
    wire.client_frame(0xC2, body);
    Ws server(GHTTP_WS_SERVER, true);
    size_t delivered = 0;
    EXPECT_EQ(server.feed(wire, wire.size(), &delivered), GHTTP_ERR_CORRUPT);
  }, s), "") << "[check: wipe-inflate-corrupt]";
}

/** Bits as RFC 1951 section 3.1.1 packs them. */
class Bits {
public:
  explicit Bits(Clear & to) : to_(to) {}
  /** A Huffman code, first bit first. */
  Bits & code(const char * bits) {
    while (*bits) {
      number(static_cast<unsigned>(*bits++ - '0'), 1);
    }
    return *this;
  }
  /** A number, lowest bit first. */
  Bits & number(unsigned v, unsigned n) {
    for (unsigned i = 0; i < n; i++) {
      held_ |= (v >> i & 1u) << count_;
      if (++count_ == 8) {
        to_.octet(held_);
        held_ = count_ = 0;
      }
    }
    return *this;
  }
  bool at_an_octet() const { return count_ == 0; }

private:
  Clear & to_;
  unsigned held_ = 0;
  unsigned count_ = 0;
};

/**
 * A compressed message that stops inside a block (RFC 1951 section 3.2.7) in
 * which a zero bit is the octet @p v and four ones are another. The octets that
 * RFC 7692 puts after it are read as more of the block, and so is what this
 * library then feeds to see whether the block had ended: its first bit is one
 * more @p v.
 */
void cut_off(uint8_t v, Clear & wire) {
  Clear body;
  Bits b(body);
  b.number(0, 1).number(2, 2).number(0, 5).number(0, 5).number(14, 4);
  // How long the codes for the lengths are, in the order 16, 17, 18, 0, 8, ...:
  // one bit for a 0, three for 1 to 4.
  for (unsigned n : {0u, 0u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 3u, 0u, 3u, 0u,
           3u, 0u, 3u}) {
    b.number(n, 3);
  }
  static const char * const length[] = {"0", "100", "101", "110", "111"};
  for (unsigned symbol = 0; symbol <= 256; symbol++) {
    b.code(length[symbol == v ? 1
            : symbol == 256   ? 2
            : symbol == 1     ? 3
            : symbol == 2 || symbol == 3 ? 4 : 0]);
  }
  b.code(length[1]);  // the one distance
  do {
    b.code("0");
  } while (!b.at_an_octet());
  wire.client_frame(0xC2, body);
}

TEST_F(Wiping, TheOctetThatShowsAMessageWasCutOffIsNotLeft) {
  // Made here, so that making them leaves nothing on the thread's stack.
  std::vector<std::unique_ptr<Clear>> wires;
  for (uint8_t v : kEach) {
    wires.push_back(std::make_unique<Clear>(512));
    cut_off(v, *wires.back());
  }
  EXPECT_EQ(follows([&](size_t i) {
    Ws server(GHTTP_WS_SERVER, true);
    size_t delivered = 0;
    EXPECT_EQ(server.feed(*wires[i], wires[i]->size(), &delivered), GHTTP_ERR_CORRUPT);
  }), "") << "[check: wipe-inflate-probe]";
}

// ---- WebSocket, sent ---------------------------------------------------------------

TEST_F(Wiping, AMessageSentIsNotLeft) {
  for (size_t n : {40u, 532u, 5000u}) {
    const Secret s;
    EXPECT_EQ(left_by([&] {
      Clear message, wire;
      message.secret(s, n);
      Ws client(GHTTP_WS_CLIENT);
      EXPECT_EQ(ghttp_ws_conn_send_message(client.c, GHTTP_WS_MESSAGE_TEXT,
                    message.data(), message.size()),
          GHTTP_OK);
      client.output(wire);
      EXPECT_GT(wire.size(), n);
    }, s), "") << n << " [check: wipe-mask]";
  }
}

TEST_F(Wiping, ACompressedMessageSentIsNotLeft) {
  const Secret s;
  EXPECT_EQ(left_by([&] {
    // What does not compress is stored, so the compressor's output has the
    // message in the clear.
    Clear message, wire;
    noise(message, 1000, 7);
    message.secret(s);
    noise(message, 1000, 11);
    Ws server(GHTTP_WS_SERVER, true);
    EXPECT_EQ(ghttp_ws_conn_send_message(server.c, GHTTP_WS_MESSAGE_BINARY,
                  message.data(), message.size()),
        GHTTP_OK);
    server.output(wire);
    EXPECT_GT(wire.size(), message.size()) << "it was compressed, and shows nothing";
  }, s), "") << "[check: wipe-deflate]";
}

// The compressor gives most of a long message up as it is taken in, and only
// the end of it when it is flushed.
TEST_F(Wiping, ALongCompressedMessageSentIsNotLeft) {
  for (size_t n : {17000u, 34000u, 66000u}) {
    std::vector<uint8_t> masked(n);
    {
      Clear message;
      noise(message, n, 7);
      for (size_t i = 0; i < n; i++) {
        masked[i] = message.data()[i] ^ kMask;
      }
    }
    EXPECT_EQ(left_by([&] {
      Clear message, wire;
      noise(message, n, 7);
      Ws server(GHTTP_WS_SERVER, true);
      EXPECT_EQ(ghttp_ws_conn_send_message(server.c, GHTTP_WS_MESSAGE_BINARY,
                    message.data(), message.size()),
          GHTTP_OK);
      server.output(wire);
      EXPECT_GT(wire.size(), message.size()) << "it was compressed, and shows nothing";
    }, masked.data(), kSecret, 1000, n / 1000), "") << n << " [check: wipe-deflate-update]";
  }
}

TEST_F(Wiping, TheReasonOfACloseSentIsNotLeft) {
  const Secret s;
  EXPECT_EQ(left_by([&] {
    Clear reason, wire;
    reason.secret(s, 120);
    Ws server(GHTTP_WS_SERVER);
    call_deep([&] {
      EXPECT_EQ(ghttp_ws_conn_close(server.c, 1000, reason.data(), reason.size()),
          GHTTP_OK);
    });
    server.output(wire);
    EXPECT_EQ(wire.size(), 2 + 2 + reason.size());
  }, s), "") << "[check: wipe-close-reason]";
}

// ---- Header values --------------------------------------------------------------------

TEST_F(Wiping, AHandshakesKeyIsNotLeft) {
  const Secret s;
  EXPECT_EQ(left_by([&] {
    Clear key(64);
    key.secret(s).text("AAAAAA==");
    char accept[GHTTP_WS_ACCEPT_LEN + 1];
    EXPECT_EQ(ghttp_ws_accept_key(reinterpret_cast<const char *>(key.data()),
                  key.size(), accept),
        GHTTP_OK);
  }, s), "") << "[check: wipe-key]";
  // Four letters of base64 are three octets, so twelve are the secret's.
  uint8_t decoded[12];
  for (size_t i = 0; i < 4; i++) {
    uint32_t v = 0;
    for (size_t k = 0; k < 4; k++) {
      v = v << 6 | (static_cast<uint32_t>(s.masked[4 * i + k] ^ kMask) - 'a' + 26);
    }
    for (size_t k = 0; k < 3; k++) {
      decoded[3 * i + k] = static_cast<uint8_t>(v >> (16 - 8 * k)) ^ kMask;
    }
  }
  EXPECT_EQ(left_by([&] {
    Clear key(64);
    key.secret(s).text("AAAAAA==");
    call_deep([&] {
      EXPECT_TRUE(ghttp_ws_key_is_valid(
          reinterpret_cast<const char *>(key.data()), key.size()));
    });
  }, decoded, sizeof decoded), "") << "[check: wipe-key-decoded]";
}

TEST_F(Wiping, AnHttp1MessageIsNotLeft) {
  for (size_t step : {size_t{1} << 20, size_t{1}}) {
    const Secret s;
    EXPECT_EQ(left_by([&] {
      Clear in;
      in.text("POST /").secret(s).text(" HTTP/1.1\r\nHost: a.test\r\nCookie: a=")
          .secret(s).text("\r\nX-Long: ").secret(s, 2000)
          .text("\r\nTransfer-Encoding: chunked\r\n\r\n10;x=\"").secret(s)
          .text("\"\r\n").secret(s).text("\r\n0\r\nX-Last: ").secret(s)
          .text("\r\n\r\n");
      GHTTP_Parser * p = nullptr;
      ASSERT_EQ(ghttp_parser_create(GHTTP_PARSE_REQUEST, nullptr, &kWiping, &p), GHTTP_OK);
      int ends = 0;
      for (size_t off = 0; off < in.size();) {
        const size_t n = in.size() - off < step ? in.size() - off : step;
        size_t pos = 0;
        GHTTP_Event e = GHTTP_EVENT_HEAD;
        while (e != GHTTP_EVENT_NEED_MORE) {
          size_t used = 0;
          ASSERT_EQ(ghttp_parser_feed(p, in.data() + off + pos, n - pos, &used, &e),
              GHTTP_OK);
          pos += used;
          ends += e == GHTTP_EVENT_END;
        }
        off += n;
      }
      EXPECT_EQ(ends, 1);
      ghttp_parser_destroy(p);
    }, s), "") << "in reads of " << step;
  }
}

/** Gives @p to what @p from has to say; how many header sections and octets of content it reported. */
void carry(GHTTP_H2Conn * from, GHTTP_H2Conn * to, int * sections, size_t * content) {
  size_t n = 0;
  const uint8_t * p = ghttp_h2_conn_output(from, &n);
  size_t off = 0;
  for (;;) {
    size_t used = 0;
    GHTTP_H2Event e;
    ASSERT_EQ(ghttp_h2_conn_feed(to, p + off, n - off, &used, &e), GHTTP_OK);
    off += used;
    if (e.type == GHTTP_H2_EVENT_NEED_MORE) {
      break;
    }
    *sections += e.type == GHTTP_H2_EVENT_HEADERS || e.type == GHTTP_H2_EVENT_TRAILERS;
    *content += e.type == GHTTP_H2_EVENT_DATA ? e.data_len : 0;
  }
  ghttp_h2_conn_output_consume(from, n);
}

TEST_F(Wiping, AnHttp2MessageIsNotLeftAtEitherEnd) {
  const Secret s;
  EXPECT_EQ(left_by([&] {
    // The secret as a field's name, as values that go through Huffman coding
    // and the dynamic tables, as content and in a trailer.
    Clear name(64), value, target, data;
    name.secret(s);
    value.secret(s, 1000);
    target.text("/").secret(s);
    data.secret(s, 5000);
    GHTTP_H2Conn * client = nullptr;
    GHTTP_H2Conn * server = nullptr;
    ASSERT_EQ(ghttp_h2_conn_create(&kWiping, GHTTP_H2_CLIENT, nullptr, &client), GHTTP_OK);
    ASSERT_EQ(ghttp_h2_conn_create(&kWiping, GHTTP_H2_SERVER, nullptr, &server), GHTTP_OK);
    GHTTP_Request * request = nullptr;
    ASSERT_EQ(ghttp_request_create(&kWiping, &request), GHTTP_OK);
    ASSERT_EQ(ghttp_request_set_method(request, "POST"), GHTTP_OK);
    ASSERT_EQ(ghttp_request_set_target(request, target.str()), GHTTP_OK);
    GHTTP_Headers * h = ghttp_request_headers(request);
    ASSERT_EQ(ghttp_headers_add(h, "Host", "a.test"), GHTTP_OK);
    ASSERT_EQ(ghttp_headers_add(h, name.str(), value.str()), GHTTP_OK);
    ASSERT_EQ(ghttp_headers_add(h, "Cookie", value.str()), GHTTP_OK);
    GHTTP_Headers * trailers = nullptr;
    ASSERT_EQ(ghttp_headers_create(&kWiping, &trailers), GHTTP_OK);
    ASSERT_EQ(ghttp_headers_add(trailers, "X-Last", value.str()), GHTTP_OK);
    uint32_t id = 0;
    size_t accepted = 0;
    ASSERT_EQ(ghttp_h2_conn_send_request(client, request, "https", 0, &id), GHTTP_OK);
    ASSERT_EQ(ghttp_h2_conn_send_data(client, id, data.data(), data.size(), 0, &accepted),
        GHTTP_OK);
    EXPECT_EQ(accepted, data.size());
    ASSERT_EQ(ghttp_h2_conn_send_trailers(client, id, trailers), GHTTP_OK);
    int sections = 0;
    size_t content = 0;
    carry(client, server, &sections, &content);
    EXPECT_EQ(sections, 2);
    EXPECT_EQ(content, data.size());
    ghttp_headers_destroy(trailers);
    ghttp_request_destroy(request);
    ghttp_h2_conn_destroy(client);
    ghttp_h2_conn_destroy(server);
  }, s), "");
}

TEST_F(Wiping, AnHttp2PingIsNotLeft) {
  for (GHTTP_H2Role role : {GHTTP_H2_SERVER, GHTTP_H2_CLIENT}) {
    const Octets<8> s;
    EXPECT_EQ(left_by([&] {
      Clear wire;
      if (role == GHTTP_H2_SERVER) {
        wire.text(GHTTP_H2_PREFACE);
      }
      wire.octet(0).octet(0).octet(0).octet(GHTTP_H2_SETTINGS);
      wire.octet(0).octet(0).octet(0).octet(0).octet(0);
      wire.octet(0).octet(0).octet(8).octet(GHTTP_H2_PING);
      wire.octet(0).octet(0).octet(0).octet(0).octet(0).secret(s);
      GHTTP_H2Conn * c = nullptr;
      ASSERT_EQ(ghttp_h2_conn_create(&kWiping, role, nullptr, &c), GHTTP_OK);
      size_t off = 0;
      int pings = 0;
      GHTTP_H2Event ev;
      call_deep([&] {
        do {
          size_t used = 0;
          ASSERT_EQ(ghttp_h2_conn_feed(c, wire.data() + off, wire.size() - off, &used, &ev),
              GHTTP_OK);
          off += used;
          pings += ev.type == GHTTP_H2_EVENT_PING;
        } while (ev.type != GHTTP_H2_EVENT_NEED_MORE);
      });
      EXPECT_EQ(pings, 1);
      ghttp_h2_conn_destroy(c);
    }, s.masked, sizeof s.masked), "") << role << " [check: wipe-ping]";
  }
}

TEST_F(Wiping, AFieldNameLoweredForHttp2IsNotLeft) {
  const Secret s;
  EXPECT_EQ(left_by([&] {
    Clear name(64);
    name.secret(s);
    GHTTP_H2Conn * client = nullptr;
    ASSERT_EQ(ghttp_h2_conn_create(&kWiping, GHTTP_H2_CLIENT, nullptr, &client), GHTTP_OK);
    GHTTP_Request * request = nullptr;
    ASSERT_EQ(ghttp_request_create(&kWiping, &request), GHTTP_OK);
    GHTTP_Headers * h = ghttp_request_headers(request);
    ASSERT_EQ(ghttp_request_set_target(request, "/"), GHTTP_OK);
    ASSERT_EQ(ghttp_headers_add(h, "Host", "a.test"), GHTTP_OK);
    ASSERT_EQ(ghttp_headers_add(h, name.str(), "1"), GHTTP_OK);
    // Refused (RFC 9113 section 8.2.2), so that nothing is encoded, whose
    // calls would write over what the name's field left.
    ASSERT_EQ(ghttp_headers_add(h, "Connection", "close"), GHTTP_OK);
    call_deep([&] {
      uint32_t id = 0;
      EXPECT_EQ(ghttp_h2_conn_send_request(client, request, "https", 1, &id),
          GHTTP_ERR_INVALID);
    });
    ghttp_request_destroy(request);
    ghttp_h2_conn_destroy(client);
  }, s), "") << "[check: wipe-field-name]";
}

#else

TEST(Wiping, TheSearchFindsWhatIsLeftOnTheStackAndTheHeap) {
  GTEST_SKIP() << "the process's memory is searched through /proc";
}

#endif

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
