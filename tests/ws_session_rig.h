/**
 * @file
 *
 * What the WebSocket session's tests share: frames written by hand from RFC
 * 6455 section 5.2 (so the tests do not borrow the library's own writer), a
 * reader of the frames the session wrote, a client built on the codec, and a
 * rig that drives a session in virtual time with an application that reads
 * every delivery at once, or does not read at all.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHTTP_TESTS_WS_SESSION_RIG_H
#define GHTTP_TESTS_WS_SESSION_RIG_H

#include <gtest/gtest.h>

#include <ghoti.io/http/http.h>

#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace wssession {

/** A frame, from RFC 6455 section 5.2. */
inline std::string frame(int opcode, const std::string & payload = "", bool fin = true,
    bool masked = true, int rsv = 0, uint32_t key = 0x37fa213d) {
  std::string s;
  s.push_back(static_cast<char>((fin ? 0x80 : 0) | ((rsv & 7) << 4) | (opcode & 15)));
  size_t n = payload.size();
  int mask_bit = masked ? 0x80 : 0;
  if (n < 126) {
    s.push_back(static_cast<char>(mask_bit | n));
  } else if (n <= 0xffff) {
    s.push_back(static_cast<char>(mask_bit | 126));
    s.push_back(static_cast<char>(n >> 8));
    s.push_back(static_cast<char>(n));
  } else {
    s.push_back(static_cast<char>(mask_bit | 127));
    for (int i = 7; i >= 0; i--) {
      s.push_back(static_cast<char>(static_cast<uint64_t>(n) >> (8 * i)));
    }
  }
  std::string k;
  for (int i = 3; i >= 0; i--) {
    k.push_back(static_cast<char>(key >> (8 * i)));
  }
  if (masked) {
    s += k;
  }
  for (size_t i = 0; i < n; i++) {
    s.push_back(static_cast<char>(payload[i] ^ (masked ? k[i % 4] : 0)));
  }
  return s;
}

/** A frame whose header claims @p claimed octets and carries none. */
inline std::string header_only(int opcode, uint64_t claimed, bool fin = true, int rsv = 0) {
  std::string s;
  s.push_back(static_cast<char>((fin ? 0x80 : 0) | ((rsv & 7) << 4) | (opcode & 15)));
  if (claimed < 126) {
    s.push_back(static_cast<char>(0x80 | claimed));
  } else if (claimed <= 0xffff) {
    s.push_back(static_cast<char>(0x80 | 126));
    s.push_back(static_cast<char>(claimed >> 8));
    s.push_back(static_cast<char>(claimed));
  } else {
    s.push_back(static_cast<char>(0x80 | 127));
    for (int i = 7; i >= 0; i--) {
      s.push_back(static_cast<char>(claimed >> (8 * i)));
    }
  }
  s += std::string("\x01\x02\x03\x04", 4);
  return s;
}

inline std::string text(const std::string & s) { return frame(1, s); }
inline std::string binary(const std::string & s) { return frame(2, s); }
inline std::string ping(const std::string & s = "") { return frame(9, s); }
inline std::string pong(const std::string & s = "") { return frame(10, s); }

inline std::string close_frame(uint16_t code = 0, const std::string & reason = "") {
  std::string body;
  if (code != 0) {
    body.push_back(static_cast<char>(code >> 8));
    body.push_back(static_cast<char>(code));
    body += reason;
  }
  return frame(8, body);
}

/** One frame of the session's output. */
struct Frame {
  int opcode;
  bool fin;
  int rsv;
  std::string payload;
  int code() const {
    return opcode == 8 && payload.size() >= 2
        ? (static_cast<uint8_t>(payload[0]) << 8) | static_cast<uint8_t>(payload[1]) : -1;
  }
};

/**
 * The frames in what an end wrote, a client's unmasked. A server masks none and a
 * client every one (RFC 6455 section 5.1).
 */
inline std::vector<Frame> frames_of(const std::string & bytes, bool from_client = false) {
  std::vector<Frame> out;
  size_t i = 0;
  while (i + 2 <= bytes.size()) {
    uint8_t b0 = static_cast<uint8_t>(bytes[i]);
    uint8_t b1 = static_cast<uint8_t>(bytes[i + 1]);
    i += 2;
    EXPECT_EQ((b1 & 0x80) != 0, from_client) << "a frame masked by a server, or not by a client";
    uint64_t n = b1 & 0x7f;
    if (n == 126) {
      n = (static_cast<uint8_t>(bytes[i]) << 8) | static_cast<uint8_t>(bytes[i + 1]);
      i += 2;
    } else if (n == 127) {
      n = 0;
      for (int k = 0; k < 8; k++) {
        n = (n << 8) | static_cast<uint8_t>(bytes[i + k]);
      }
      i += 8;
    }
    std::string key(4, '\0');
    if (from_client && i + 4 <= bytes.size()) {
      key = bytes.substr(i, 4);
      i += 4;
    }
    EXPECT_LE(i + n, bytes.size()) << "a frame cut short";
    if (i + n > bytes.size()) {
      break;
    }
    std::string payload = bytes.substr(i, n);
    for (size_t k = 0; k < payload.size(); k++) {
      payload[k] = static_cast<char>(payload[k] ^ key[k % 4]);
    }
    out.push_back({b0 & 15, (b0 & 0x80) != 0, (b0 >> 4) & 7, payload});
    i += n;
  }
  return out;
}

/** One delivery as the tests compare it. */
struct Delivery {
  GHTTP_WsDeliveryType type = GHTTP_WS_DELIVERY_NONE;
  bool binary = false;
  std::string data;
  bool more = false;
  uint32_t fragments = 0;
  bool compressed = false;
  uint16_t code = 0;
  bool clean = false;
  bool operator==(const Delivery &) const = default;
};

inline std::ostream & operator<<(std::ostream & os, const Delivery & d) {
  if (d.type == GHTTP_WS_DELIVERY_CLOSE) {
    return os << "CLOSE(" << d.code << (d.clean ? ", clean" : "") << ")";
  }
  return os << (d.binary ? "BINARY(" : "TEXT(") << d.data.size() << (d.more ? ", more" : "") << ")";
}

inline GHTTP_WsNegotiated deflate_negotiated(bool server_nct, bool client_nct,
    int server_bits = 0, int client_bits = 0) {
  GHTTP_WsNegotiated n;
  ghttp_ws_negotiated_default(&n);
  n.deflate = 1;
  n.deflate_params.server_no_context_takeover = server_nct;
  n.deflate_params.client_no_context_takeover = client_nct;
  n.deflate_params.server_max_window_bits = static_cast<uint8_t>(server_bits);
  n.deflate_params.client_max_window_bits = static_cast<uint8_t>(client_bits);
  return n;
}

inline GHTTP_Result counting_random(void * ctx, void * out, size_t n) {
  uint32_t * c = static_cast<uint32_t *>(ctx);
  uint8_t * p = static_cast<uint8_t *>(out);
  for (size_t i = 0; i < n; i++) {
    *c = *c * 1664525u + 1013904223u;
    p[i] = static_cast<uint8_t>(*c >> 24);
  }
  return GHTTP_OK;
}

/** A client on the codec: what it sends is what a real peer's bytes are. */
struct Client {
  GHTTP_WsConn * c = nullptr;
  uint32_t rng = 12345;
  explicit Client(const GHTTP_WsNegotiated * neg = nullptr,
      const GHTTP_WsLimits * limits = nullptr) {
    EXPECT_EQ(ghttp_ws_conn_create(nullptr, GHTTP_WS_CLIENT, limits, neg, &c), GHTTP_OK);
    ghttp_ws_conn_set_random(c, counting_random, &rng);
    ghttp_ws_conn_set_compress_min(c, 0);
  }
  ~Client() { ghttp_ws_conn_destroy(c); }
  Client(const Client &) = delete;
  Client & operator=(const Client &) = delete;
  /** The octets it has queued, taken. */
  std::string Take() {
    size_t n = 0;
    const uint8_t * p = ghttp_ws_conn_output(c, &n);
    std::string s(reinterpret_cast<const char *>(p), n);
    ghttp_ws_conn_output_consume(c, n);
    return s;
  }
  std::string Text(const std::string & s) {
    EXPECT_EQ(ghttp_ws_conn_send_message(c, GHTTP_WS_MESSAGE_TEXT, s.data(), s.size()), GHTTP_OK);
    return Take();
  }
  std::string Binary(const std::string & s) {
    EXPECT_EQ(ghttp_ws_conn_send_message(c, GHTTP_WS_MESSAGE_BINARY, s.data(), s.size()), GHTTP_OK);
    return Take();
  }
};

/** What a test starts from. */
inline GHTTP_WsSessionConfig default_config() {
  GHTTP_WsSessionConfig c;
  ghttp_ws_session_config_default(&c);
  c.owns_transport = 0;
  c.compress_min_bytes = 0;
  return c;
}

/** The codec's room for a frame of @p n octets at its worst. */
constexpr size_t kFrameWorst(size_t n) { return n + n / 8 + 128 + 14; }
/** Its room for control frames past that. */
constexpr size_t kControlSlack = 1024;

/** A session and the application on top of it, in virtual time. */
struct Rig {
  GHTTP_WsSessionConfig config = default_config();
  GHTTP_WsNegotiated neg;
  const GHTTP_Allocator * allocator = nullptr;
  GHTTP_WsSession * ws = nullptr;
  uint64_t now = 1000;
  uint32_t rng = 777;

  std::vector<Delivery> got;  // every delivery taken
  std::string out;            // every octet of output consumed
  bool reading = true;        // the application takes every delivery as it comes
  bool write_out = true;      // the transport takes every octet at once
  std::vector<std::pair<GHTTP_WsSessionReport, int>> reports;

  Rig() {
    ghttp_ws_negotiated_default(&neg);
  }
  ~Rig() { ghttp_ws_session_destroy(ws); }
  Rig(const Rig &) = delete;
  Rig & operator=(const Rig &) = delete;

  GHTTP_Result Make() {
    config.allocator = allocator;
    config.negotiated = neg.deflate ? &neg : nullptr;
    config.report = [](void * ctx, GHTTP_WsSessionReport what, int detail) {
      static_cast<Rig *>(ctx)->reports.push_back({what, detail});
    };
    config.report_ctx = this;
    // Read as its bytes: a test puts a role here that C++ may not load as one.
    int role = 0;
    static_assert(sizeof role == sizeof config.role, "the role is read as an int");
    std::memcpy(&role, &config.role, sizeof role);
    if (role == GHTTP_WS_CLIENT) {
      config.random = counting_random;
      config.random_ctx = &rng;
    }
    return ghttp_ws_session_create(&config, now, &ws);
  }

  /** Take one delivery if there is one. */
  bool TakeOne() {
    GHTTP_WsDelivery e;
    if (!ghttp_ws_session_take(ws, now, &e)) {
      return false;
    }
    Delivery d;
    d.type = e.type;
    d.binary = e.binary;
    d.data.assign(reinterpret_cast<const char *>(e.data), e.len);
    d.more = e.more;
    d.fragments = e.fragments;
    d.compressed = e.compressed;
    d.code = e.code;
    d.clean = e.clean;
    got.push_back(d);
    return true;
  }

  /** Consume all the output at once. */
  void Flush() {
    size_t n = 0;
    const uint8_t * p = ghttp_ws_session_output(ws, &n);
    if (n > 0) {
      out.append(reinterpret_cast<const char *>(p), n);
      EXPECT_EQ(ghttp_ws_session_output_consume(ws, now, n), GHTTP_OK);
    }
  }

  /** Run until nothing more can happen without time or octets. */
  void Settle() {
    for (int guard = 0; guard < 1000000; guard++) {
      bool did = false;
      if (reading && ghttp_ws_session_has_delivery(ws)) {
        did = TakeOne() || did;
      }
      if (write_out && ghttp_ws_session_output_size(ws) > 0) {
        Flush();
        did = true;
      }
      if (reading && ghttp_ws_session_wants_read(ws) && ghttp_ws_session_pending(ws)) {
        size_t used = 0;
        ghttp_ws_session_feed(ws, now, nullptr, 0, &used);
        did = true;
      }
      if (!did) {
        return;
      }
    }
    FAIL() << "Settle did not settle";
  }

  /** Offer octets as a carrier would: what is used is dropped, the rest offered again. */
  size_t Feed(const std::string & bytes) {
    size_t off = 0;
    for (int guard = 0; guard < 1000000; guard++) {
      Settle();
      if (off >= bytes.size() || !ghttp_ws_session_wants_read(ws)) {
        break;
      }
      size_t used = 0;
      EXPECT_EQ(ghttp_ws_session_feed(ws, now,
                    reinterpret_cast<const uint8_t *>(bytes.data()) + off, bytes.size() - off, &used),
          GHTTP_OK);
      off += used;
      if (used == 0 && !ghttp_ws_session_has_delivery(ws)) {
        break;
      }
    }
    Settle();
    return off;
  }

  /** One octet at a time. */
  void FeedBytewise(const std::string & bytes) {
    for (char c : bytes) {
      Feed(std::string(1, c));
    }
  }

  /** Move time and run the clocks. */
  void At(uint64_t t) {
    now = t;
    ghttp_ws_session_tick(ws, now);
    Settle();
  }

  std::vector<Frame> Frames() const { return frames_of(out, config.role == GHTTP_WS_CLIENT); }

  /** The deliveries, the parts of a message joined. */
  std::vector<Delivery> Joined() const {
    std::vector<Delivery> r;
    Delivery acc;
    bool open = false;
    for (const Delivery & d : got) {
      if (d.type != GHTTP_WS_DELIVERY_MESSAGE || (!d.more && !open)) {
        r.push_back(d);
        continue;
      }
      if (!open) {
        acc = d;
        open = true;
      } else {
        acc.data += d.data;
      }
      if (!d.more) {
        acc.more = false;
        acc.fragments = d.fragments;
        r.push_back(acc);
        open = false;
      }
    }
    return r;
  }
};

}  // namespace wssession

#endif  // GHTTP_TESTS_WS_SESSION_RIG_H
