/**
 * @file
 *
 * The HTTP/2 connection's record of its streams: which are open, how the
 * others ended, and how many count against the limits. The numbers it keeps
 * are checked against a model kept here and against a walk over the whole
 * record (ghttp_h2_conn_streams_consistent()), after every step of scripted
 * and random sequences, at a server and at a client. The last tests hold the
 * cost of a frame: it may not grow with the number of open or closed streams.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <deque>
#include <map>
#include <random>
#include <string>
#include <vector>

#include "test_helpers.h"
#include "h2_helpers.h"
#include "failing_allocator.h"
#include "tracking_allocator.h"
#include "../../src/http/h2_internal.h"

using namespace ghttptest;

namespace {

using Events = std::vector<std::string>;

/** Limits under which only the streams' own are met. */
GHTTP_H2Limits stream_limits(uint32_t concurrent, uint32_t closed) {
  GHTTP_H2Limits l = limits();
  l.max_concurrent_streams = concurrent;
  l.max_streams = concurrent;
  l.max_closed_streams = closed;
  l.max_rst_per_interval = UINT32_MAX - 1;
  l.max_settings_per_interval = UINT32_MAX - 1;
  l.max_ignored_window_updates_per_interval = UINT32_MAX - 1;
  return l;
}

/** The walk agrees with the number kept, and both with @p want. */
void expect_open(const GHTTP_H2Conn * c, size_t want) {
  size_t open = 0;
  EXPECT_TRUE(ghttp_h2_conn_streams_consistent(c, &open));
  EXPECT_EQ(open, want);
  EXPECT_EQ(ghttp_h2_conn_stream_count(c), want);
}

GHTTP_Result respond(GHTTP_H2Conn * c, uint32_t id, bool end) {
  GHTTP_Response * r = nullptr;
  EXPECT_EQ(ghttp_response_create(nullptr, &r), GHTTP_OK);
  EXPECT_EQ(ghttp_response_set_status(r, 200, ""), GHTTP_OK);
  GHTTP_Result result = ghttp_h2_conn_send_response(c, id, r, end);
  ghttp_response_destroy(r);
  return result;
}

GHTTP_Result ask(GHTTP_H2Conn * c, bool end, uint32_t * id) {
  GHTTP_Request * r = nullptr;
  EXPECT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
  EXPECT_EQ(ghttp_request_set_method(r, end ? "GET" : "POST"), GHTTP_OK);
  EXPECT_EQ(ghttp_request_set_target(r, "/"), GHTTP_OK);
  EXPECT_EQ(ghttp_headers_add(ghttp_request_headers(r), "Host", "example.com"), GHTTP_OK);
  GHTTP_Result result = ghttp_h2_conn_send_request(c, r, "https", end, id);
  ghttp_request_destroy(r);
  return result;
}

enum How { SENT, RECEIVED, ENDED };

/** What a connection must know of its streams, kept the slow way. */
struct Model {
  struct Open {
    bool local = false;   // this side has ended it
    bool remote = false;  // the peer has
    bool answered = false;
    int64_t offset = 0;   // WINDOW_UPDATEs received
  };
  size_t ring;
  std::map<uint32_t, Open> open;
  std::deque<std::pair<uint32_t, How>> closed;
  uint32_t forgotten = 0;  // the highest identifier forgotten
  uint32_t highest = 0;
  int64_t initial = 65535;

  explicit Model(size_t ring_size) : ring(ring_size) {}

  void close(uint32_t id, How how) {
    open.erase(id);
    closed.push_back({id, how});
    if (closed.size() > ring) {
      forgotten = std::max(forgotten, closed.front().first);
      closed.pop_front();
    }
  }
  void close_if_done(uint32_t id) {
    if (open.at(id).local && open.at(id).remote) close(id, ENDED);
  }
  const How * how(uint32_t id) const {
    for (auto & e : closed) {
      if (e.first == id) return &e.second;
    }
    return nullptr;
  }
  /** What DATA or HEADERS on @p id, which is not open, does: "" for nothing. */
  std::string late(uint32_t id) const {
    const How * h = how(id);
    if (h) return *h == SENT ? "" : "ERROR CORRUPT STREAM_CLOSED";
    return id <= forgotten ? "" : "ERROR CORRUPT PROTOCOL_ERROR";
  }

  void check(const GHTTP_H2Conn * c) const {
    expect_open(c, open.size());
    for (uint32_t id = 0; id <= highest + 3; id++) {
      ASSERT_EQ(ghttp_h2_conn_stream_is_active(c, id) != 0, open.count(id) == 1) << id;
    }
    for (auto & [id, s] : open) {
      int64_t window = 0;
      ASSERT_EQ(ghttp_h2_conn_stream_windows(c, id, &window, nullptr), GHTTP_OK) << id;
      ASSERT_EQ(window, initial + s.offset) << id;
    }
  }
};

struct Random {
  std::mt19937 g;
  explicit Random(uint32_t seed) : g(seed) {}
  uint32_t below(uint32_t n) { return static_cast<uint32_t>(g() % n); }
  bool one_in(uint32_t n) { return below(n) == 0; }
  /** An open stream mostly; now and then any identifier used so far. */
  uint32_t pick(const Model & m) {
    if (!m.open.empty() && !one_in(4)) {
      auto it = m.open.begin();
      std::advance(it, below(static_cast<uint32_t>(m.open.size())));
      return it->first;
    }
    return m.highest == 0 ? 0 : 1 + 2 * below((m.highest + 1) / 2);
  }
};

std::string name(uint32_t id) { return std::to_string(id); }

/** One server connection driven at random. How many steps it lived is added to @p steps. */
void random_server(uint32_t seed, size_t * steps) {
  Random r(seed);
  uint32_t limit = 1 + r.below(12);
  uint32_t ring = r.below(7);
  GHTTP_H2Limits lim = stream_limits(limit, ring);
  if (r.one_in(2)) lim.max_streams = limit + 5;
  Side s(GHTTP_H2_SERVER, &lim);
  Block blk;
  s.feed(client_open() + settings_ack());
  s.take_events();
  Model m(ring);
  uint32_t accepted = 0;
  uint32_t last = UINT32_MAX;  // the last stream of the GOAWAY sent
  for (int step = 0; step < 400; step++, ++*steps) {
    SCOPED_TRACE("seed " + name(seed) + " step " + std::to_string(step));
    Events want;
    bool dead = false;
    uint32_t id = r.pick(m);
    bool is_open = m.open.count(id) == 1;
    uint32_t op = r.below(20);
    // A late frame that ends the connection is sent only now and then, or no
    // connection would live long enough to be worth testing.
    auto late = [&]() {
      std::string e = m.late(id);
      if (!e.empty()) {
        want.push_back(e);
        dead = true;
      }
      return e.empty() || r.one_in(40);
    };
    if (op < 8 || id == 0) {
      id = (m.highest == 0 ? 1 : m.highest + 2) + 2 * (r.one_in(5) ? r.below(4) : 0);
      m.highest = id;
      bool bad = r.one_in(8);
      bool end = r.one_in(2);
      std::string b = blk(bad ? HList{{":method", "GET"}, {"x", name(id)}}
                              : request_list(end ? "GET" : "POST", "/", {{"x", name(id % 9)}}));
      uint8_t flags = end ? END_STREAM : 0;
      if (r.one_in(4)) {
        // In two frames, and another stream is reset between them.
        s.feed(headers(id, b.substr(0, 1), flags));
        m.check(s.c);
        if (!m.open.empty()) {
          uint32_t other = m.open.begin()->first;
          ASSERT_EQ(ghttp_h2_conn_reset_stream(s.c, other, GHTTP_H2_CANCEL), GHTTP_OK);
          m.close(other, SENT);
          m.check(s.c);
        }
        s.feed(continuation(id, b.substr(1)));
      } else {
        s.feed(headers(id, b, static_cast<uint8_t>(flags | END_HEADERS)));
      }
      Events got = s.take_events();
      ASSERT_EQ(got.size(), 1u);
      if (id > last || m.open.size() >= limit) {
        ASSERT_EQ(got[0], "STREAM_ERROR " + name(id) + " REFUSED_STREAM");
        m.close(id, SENT);
      } else if (bad) {
        ASSERT_EQ(got[0], "STREAM_ERROR " + name(id) + " PROTOCOL_ERROR");
        m.close(id, SENT);
      } else {
        ASSERT_EQ(got[0].rfind("HEADERS " + name(id) + " ", 0), 0u) << got[0];
        m.open[id].remote = end;
        accepted = id;
      }
    } else if (op == 8 || op == 9) {
      s.feed(rst(id, GHTTP_H2_CANCEL));
      if (is_open) {
        want.push_back("RESET " + name(id) + " CANCEL");
        m.close(id, RECEIVED);
      }
    } else if (op == 10 || op == 11) {
      if (is_open && m.open[id].remote) {
        want.push_back("STREAM_ERROR " + name(id) + " STREAM_CLOSED");
        m.close(id, SENT);
      } else if (is_open) {
        want.push_back("DATA " + name(id) + " end \"\"");
        m.open[id].remote = true;
        m.close_if_done(id);
      } else if (!late()) {
        continue;
      }
      s.feed(data(id, "", true));
    } else if (op == 12) {
      if (is_open && m.open[id].remote) {
        want.push_back("STREAM_ERROR " + name(id) + " STREAM_CLOSED");
        m.close(id, SENT);
      } else if (is_open) {
        want.push_back("TRAILERS " + name(id) + " [t: 1]");
        m.open[id].remote = true;
        m.close_if_done(id);
      } else if (!late()) {
        continue;
      }
      s.feed(headers(id, blk({{"t", "1"}}), END_HEADERS | END_STREAM));
    } else if (op == 13) {
      bool size = r.one_in(2);  // a PRIORITY of four octets, or an increment of zero
      s.feed(size ? frame(GHTTP_H2_PRIORITY, 0, id, u32(0)) : window_update(id, 0));
      if (is_open) {
        want.push_back("STREAM_ERROR " + name(id)
            + (size ? " FRAME_SIZE_ERROR" : " PROTOCOL_ERROR"));
        m.close(id, SENT);
      }
    } else if (op == 14) {
      s.feed(window_update(id, 1 + r.below(1000)));
      Events got = s.take_events();
      ASSERT_EQ(got.size(), is_open ? 1u : 0u);
      if (is_open) {
        m.open[id].offset += std::stoll(got[0].substr(got[0].find('+') + 1));
      }
    } else if (op == 15) {
      // Three values in one frame, and only the last stands.
      uint32_t v = r.below(100000);
      s.feed(settings({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1u << 20},
          {GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0},
          {GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, v}}));
      want.push_back("SETTINGS");
      m.initial = v;
    } else if (op == 16 || op == 17) {
      bool end = !r.one_in(3);
      bool can = is_open && !m.open[id].answered;
      ASSERT_EQ(respond(s.c, id, end), can ? GHTTP_OK : GHTTP_ERR_INVALID);
      if (can) {
        m.open[id].answered = true;
        m.open[id].local = end;
        m.close_if_done(id);
      }
    } else if (op == 18) {
      auto drop = r.one_in(2) ? ghttp_h2_conn_reset_stream : ghttp_h2_conn_refuse_stream;
      ASSERT_EQ(drop(s.c, id, GHTTP_H2_CANCEL), is_open ? GHTTP_OK : GHTTP_ERR_INVALID);
      if (is_open) m.close(id, SENT);
    } else if (r.one_in(10)) {
      if (last == UINT32_MAX && r.one_in(2)) {
        ASSERT_EQ(ghttp_h2_conn_announce_shutdown(s.c, nullptr, 0), GHTTP_OK);
        last = GHTTP_H2_MAX_STREAM_ID;
      } else {
        ASSERT_EQ(ghttp_h2_conn_shutdown(s.c, GHTTP_H2_NO_ERROR, nullptr, 0), GHTTP_OK);
        last = std::min(last, accepted);
      }
    }
    ASSERT_EQ(s.take_events(), want);
    m.check(s.c);
    if (dead || ::testing::Test::HasFailure()) return;
  }
}

/** One client connection driven at random, up to a last GOAWAY or two. */
void random_client(uint32_t seed, size_t * steps, size_t * unprocessed) {
  Random r(seed);
  uint32_t most = 1 + r.below(12);
  uint32_t ring = r.below(7);
  GHTTP_H2Limits lim = stream_limits(most, ring);
  Side s(GHTTP_H2_CLIENT, &lim);
  Block blk;
  s.feed(settings({}) + settings_ack());
  s.take_events();
  Model m(ring);
  uint32_t allowed = UINT32_MAX;  // the server's SETTINGS_MAX_CONCURRENT_STREAMS
  uint32_t last = UINT32_MAX;     // the last stream of the GOAWAY received
  for (int step = 0; step < 300; step++, ++*steps) {
    SCOPED_TRACE("seed " + name(seed) + " step " + std::to_string(step));
    Events want;
    uint32_t id = r.pick(m);
    bool is_open = m.open.count(id) == 1;
    bool room = m.open.size() < std::min(most, allowed);
    ASSERT_EQ(ghttp_h2_conn_can_open_stream(s.c) != 0, room && last == UINT32_MAX);
    uint32_t op = r.below(16);
    if (op < 7 || id == 0) {
      bool end = r.one_in(2);
      uint32_t got = 0;
      GHTTP_Result result = ask(s.c, end, &got);
      if (last != UINT32_MAX) {
        ASSERT_EQ(result, GHTTP_ERR_INVALID);
      } else if (!room) {
        ASSERT_EQ(result, GHTTP_ERR_LIMIT);
      } else {
        ASSERT_EQ(result, GHTTP_OK);
        ASSERT_EQ(got, m.highest == 0 ? 1 : m.highest + 2);
        m.highest = got;
        m.open[got].local = end;
      }
    } else if (op < 11) {
      if (!is_open) continue;
      bool end = !r.one_in(3);
      bool again = m.open[id].answered && !end;
      s.feed(headers(id, blk(m.open[id].answered ? HList{{"t", "1"}} : response_list()),
          static_cast<uint8_t>(END_HEADERS | (end ? END_STREAM : 0))));
      Events got = s.take_events();
      ASSERT_EQ(got.size(), 1u);
      if (m.open[id].remote) {
        ASSERT_EQ(got[0], "STREAM_ERROR " + name(id) + " STREAM_CLOSED");
        m.close(id, SENT);
      } else if (again) {
        ASSERT_EQ(got[0], "STREAM_ERROR " + name(id) + " PROTOCOL_ERROR");
        m.close(id, SENT);
      } else {
        m.open[id].answered = true;
        m.open[id].remote = end;
        m.close_if_done(id);
      }
    } else if (op == 11) {
      s.feed(rst(id, GHTTP_H2_CANCEL));
      if (is_open) {
        want.push_back("RESET " + name(id) + " CANCEL");
        m.close(id, RECEIVED);
      }
    } else if (op == 12) {
      ASSERT_EQ(ghttp_h2_conn_reset_stream(s.c, id, GHTTP_H2_CANCEL),
          is_open ? GHTTP_OK : GHTTP_ERR_INVALID);
      if (is_open) m.close(id, SENT);
    } else if (op == 13) {
      allowed = r.below(14);
      s.feed(settings({{GHTTP_H2_SETTINGS_MAX_CONCURRENT_STREAMS, allowed}}));
      want.push_back("SETTINGS");
    } else if (op == 14 && step > 60 && r.one_in(4)) {
      last = std::min(last, r.below(m.highest + 3));
      s.feed(goaway(last, GHTTP_H2_NO_ERROR));
      want.push_back("GOAWAY last=" + name(last) + " NO_ERROR \"\"");
      std::vector<uint32_t> lost;
      for (auto & e : m.open) {
        if (e.first > last) lost.push_back(e.first);
      }
      for (uint32_t gone : lost) {
        want.push_back("UNPROCESSED " + name(gone));
        m.close(gone, RECEIVED);
      }
      *unprocessed += lost.size();
    }
    ASSERT_EQ(s.take_events(), want);
    m.check(s.c);
    if (::testing::Test::HasFailure()) return;
  }
}

} // namespace

// ---- The number that is compared with the limits ----------------------------

// The limit is three. Each way a stream can end makes room for exactly one
// more: the next is taken, and the one after it refused.
TEST(H2StreamCount, EveryWayAStreamEndsMakesRoomForExactlyOneMore_Section5_1_2) {
  struct Way {
    const char * name;
    void (*end)(Side & s, uint32_t id);
  };
  const Way ways[] = {
      {"the peer resets it", [](Side & s, uint32_t id) { s.feed(rst(id, GHTTP_H2_CANCEL)); }},
      {"both sides end it, the peer first",
          [](Side & s, uint32_t id) {
            s.feed(data(id, "", true));
            EXPECT_EQ(respond(s.c, id, true), GHTTP_OK);
          }},
      {"both sides end it, this side first",
          [](Side & s, uint32_t id) {
            EXPECT_EQ(respond(s.c, id, true), GHTTP_OK);
            s.feed(data(id, "", true));
          }},
      {"the application resets it",
          [](Side & s, uint32_t id) {
            EXPECT_EQ(ghttp_h2_conn_reset_stream(s.c, id, GHTTP_H2_CANCEL), GHTTP_OK);
          }},
      {"the application refuses it",
          [](Side & s, uint32_t id) {
            EXPECT_EQ(ghttp_h2_conn_refuse_stream(s.c, id, GHTTP_H2_REFUSED_STREAM), GHTTP_OK);
          }},
      {"a stream error", [](Side & s, uint32_t id) { s.feed(window_update(id, 0)); }},
  };
  GHTTP_H2Limits lim = stream_limits(3, 4);
  for (size_t place = 0; place < 3; place++) {  // the first, the middle, the last
    Side s(GHTTP_H2_SERVER, &lim);
    Block blk;
    s.feed(client_open() + settings_ack());
    uint32_t next = 1;
    auto open = [&](bool taken) {
      s.take_events();
      s.feed(headers(next, blk(request_list("POST")), END_HEADERS));
      Events e = s.take_events();
      ASSERT_EQ(e.size(), 1u);
      if (taken) {
        EXPECT_EQ(e[0].rfind("HEADERS", 0), 0u) << e[0];
      } else {
        EXPECT_EQ(e[0], "STREAM_ERROR " + name(next) + " REFUSED_STREAM");
      }
      next += 2;
    };
    std::vector<uint32_t> ids;
    for (int i = 0; i < 3; i++) {
      ids.push_back(next);
      open(true);
    }
    open(false);
    for (const Way & w : ways) {
      SCOPED_TRACE(std::string(w.name) + ", place " + std::to_string(place));
      w.end(s, ids[place]);
      expect_open(s.c, 2);
      ids.erase(ids.begin() + static_cast<std::ptrdiff_t>(place));
      ids.push_back(next);
      open(true);
      expect_open(s.c, 3);
      open(false);
      expect_open(s.c, 3);
    }
  }
}

TEST(H2StreamCount, AStreamRefusedOrMalformedWasNeverCounted) {
  GHTTP_H2Limits lim = stream_limits(2, 0);  // nothing closed is remembered
  Side s(GHTTP_H2_SERVER, &lim);
  Block blk;
  s.feed(client_open() + settings_ack());
  for (uint32_t id = 1; id < 41; id += 2) {
    s.feed(headers(id, blk({{":method", "GET"}}), END_HEADERS | END_STREAM));
    expect_open(s.c, 0);
  }
  ASSERT_EQ(ghttp_h2_conn_shutdown(s.c, GHTTP_H2_NO_ERROR, nullptr, 0), GHTTP_OK);
  s.feed(headers(41, blk(request_list()), END_HEADERS | END_STREAM));
  expect_open(s.c, 0);
  EXPECT_EQ(s.result, GHTTP_OK);
}

TEST(H2StreamCount, ServersDrivenAtRandomAgreeWithAModelAndWithTheWalk) {
  size_t steps = 0;
  for (uint32_t seed = 1; seed <= 150 && !HasFailure(); seed++) {
    random_server(seed, &steps);
  }
  EXPECT_GT(steps, 15000u) << "the connections ended too soon to have tested much";
}

TEST(H2StreamCount, ClientsDrivenAtRandomAgreeWithAModelAndWithTheWalk) {
  size_t steps = 0;
  size_t unprocessed = 0;
  for (uint32_t seed = 1; seed <= 150 && !HasFailure(); seed++) {
    random_client(seed, &steps, &unprocessed);
  }
  EXPECT_GT(steps, 15000u);
  EXPECT_GT(unprocessed, 100u) << "no GOAWAY met open streams";
}

// Each allocation of a conversation refused in turn, alone and with all later
// ones: whatever the connection then says, its record is whole.
TEST(H2StreamCount, ARefusedAllocationLeavesTheRecordWhole) {
  GHTTP_H2Limits lim = stream_limits(20, 3);
  for (size_t run : {size_t{1}, size_t{0}}) {
    bool refused = true;
    size_t at = 0;
    for (; refused; at++) {
      SCOPED_TRACE("allocation " + std::to_string(at));
      ASSERT_LT(at, 5000u);
      FailingAllocator a(at, run);
      {
        Side s(GHTTP_H2_SERVER, &lim, a.get(), false);
        if (s.c) {
          Block blk;
          auto step = [&](const std::string & bytes) {
            s.feed(bytes);
            size_t open = 0;
            ASSERT_TRUE(ghttp_h2_conn_streams_consistent(s.c, &open));
            ASSERT_EQ(open, ghttp_h2_conn_stream_count(s.c));
          };
          step(client_open() + settings_ack());
          for (uint32_t id = 1; id < 101; id += 2) {
            step(headers(id, blk(request_list("POST")), END_HEADERS));
            if (id % 6 == 1) step(rst(id, GHTTP_H2_CANCEL));
            if (id % 6 == 3 && s.result == GHTTP_OK) {
              (void)ghttp_h2_conn_reset_stream(s.c, id, GHTTP_H2_CANCEL);
              step("");
            }
          }
        }
      }
      refused = a.failed();
      EXPECT_EQ(a.live(), 0u);
    }
    EXPECT_GT(at, 20u);
  }
}

// ---- The windows, kept as what each stream has over the setting --------------

// The streams are read once for each SETTINGS frame, not once for the
// connection: a stream's window that grew since is seen by the next.
TEST(H2StreamWindows, ARaisedInitialWindowIsHeldToTheLargestWindowThereIsNow_Section6_9_2) {
  const uint32_t top = GHTTP_H2_MAX_WINDOW;
  GHTTP_H2Limits lim = stream_limits(10, 10);
  Side s(GHTTP_H2_SERVER, &lim);
  Block blk;
  s.feed(client_open() + settings_ack());
  for (uint32_t id : {1u, 3u, 5u}) {
    s.feed(headers(id, blk(request_list("POST")), END_HEADERS));
  }
  s.feed(settings({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, top}}));
  s.feed(settings({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 100}}));
  s.feed(window_update(3, 11));
  s.feed(settings({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, top - 11}}));
  int64_t w = 0;
  ASSERT_EQ(ghttp_h2_conn_stream_windows(s.c, 3, &w, nullptr), GHTTP_OK);
  EXPECT_EQ(w, static_cast<int64_t>(top)) << "to the maximum";
  ASSERT_EQ(ghttp_h2_conn_stream_windows(s.c, 5, &w, nullptr), GHTTP_OK);
  EXPECT_EQ(w, static_cast<int64_t>(top) - 11);
  ASSERT_EQ(s.result, GHTTP_OK);
  // One more is one too many, although the frame ends on a value that fits.
  s.feed(settings({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, top - 10},
      {GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}}));
  EXPECT_EQ(s.events.back(), "ERROR CORRUPT FLOW_CONTROL_ERROR");
}

// ---- What a frame costs -------------------------------------------------------

namespace {

double seconds() { return static_cast<double>(std::clock()) / CLOCKS_PER_SEC; }

/** The processor time of @p body, the least of several runs. */
template <typename F> double least(F body) {
  double best = 1e9;
  for (int i = 0; i < 5; i++) {
    double from = seconds();
    body();
    best = std::min(best, seconds() - from);
  }
  return best;
}

struct Costs {
  double churn;  // a reset of the oldest stream and a new one in its place
  double late;   // DATA on a stream closed long ago
};

Costs costs_with(uint32_t streams) {
  GHTTP_H2Limits lim = stream_limits(streams, streams);
  Side s(GHTTP_H2_SERVER, &lim);
  Block blk;
  s.feed(client_open() + settings_ack());
  const std::string request = blk(request_list("POST"));
  const std::string again = blk(request_list("POST"));  // from the table
  uint32_t next = 1;
  uint32_t oldest = 1;
  s.feed(headers(next, request, END_HEADERS));
  for (next = 3; next < 2 * streams; next += 2) s.feed(headers(next, again, END_HEADERS));
  auto churn = [&](int n) {
    std::string bytes;
    for (int i = 0; i < n; i++) {
      bytes += rst(oldest, GHTTP_H2_CANCEL) + headers(next, again, END_HEADERS);
      oldest += 2;
      next += 2;
    }
    return bytes;
  };
  // Fill the memory of closed streams first, with ones this side has reset.
  for (uint32_t i = 0; i < streams; i++) {
    EXPECT_EQ(ghttp_h2_conn_reset_stream(s.c, oldest, GHTTP_H2_CANCEL), GHTTP_OK);
    oldest += 2;
    s.feed(headers(next, again, END_HEADERS));
    next += 2;
  }
  std::string late;
  for (int i = 0; i < 2000; i++) late += data(oldest - 2, "x");
  Costs c;
  c.late = least([&]() { s.feed(late); });
  c.churn = least([&]() { s.feed(churn(2000)); });
  EXPECT_EQ(s.result, GHTTP_OK);
  expect_open(s.c, streams);
  return c;
}

} // namespace

// The limits are the application's to raise, so what a peer can make a frame
// cost may not grow with them. Sixty-four times the streams: a walk over them
// costs tens of times as much, and finding one by halving a little more.
TEST(H2StreamCost, AFrameCostsNoMoreForTheOtherStreamsThereAre) {
  Costs few = costs_with(512);
  Costs many = costs_with(512 * 64);
  EXPECT_LT(many.churn, few.churn * 8) << "[check: h2 stream opened]";
  EXPECT_LT(many.late, few.late * 8) << "[check: h2 frame on a closed stream]";
}

namespace {

/** Feeds whole frames and drops the events, so that only the frames cost. */
GHTTP_Result feed_quietly(GHTTP_H2Conn * c, const std::string & bytes) {
  size_t off = 0;
  GHTTP_H2Event ev;
  do {
    size_t used = 0;
    GHTTP_Result r = ghttp_h2_conn_feed(c, bytes.data() + off, bytes.size() - off, &used, &ev);
    if (r != GHTTP_OK) return r;
    off += used;
  } while (ev.type != GHTTP_H2_EVENT_NEED_MORE);
  size_t queued = 0;
  (void)ghttp_h2_conn_output(c, &queued);
  ghttp_h2_conn_output_consume(c, queued);
  return GHTTP_OK;
}

/** One SETTINGS frame that raises SETTINGS_INITIAL_WINDOW_SIZE @p times times. */
std::string raises_the_window(uint32_t times) {
  std::string payload;
  for (uint32_t i = 0; i < times; i++) {
    payload += {0, GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE};
    payload += u32(100 + i);
  }
  return settings({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1}})
      + frame(GHTTP_H2_SETTINGS, 0, 0, payload);
}

/** The cost of a GOAWAY that repeats the one before it, at a client that
 *  remembers @p streams streams the first one ended. */
double repeated_goaway_with(uint32_t streams) {
  GHTTP_H2Limits lim = stream_limits(streams, streams);
  Side s(GHTTP_H2_CLIENT, &lim);
  s.feed(settings({}) + settings_ack());
  for (uint32_t i = 0; i < streams; i++) {
    uint32_t id = 0;
    EXPECT_EQ(ask(s.c, true, &id), GHTTP_OK);
    s.drain();
  }
  EXPECT_EQ(feed_quietly(s.c, goaway(0, GHTTP_H2_NO_ERROR)), GHTTP_OK);
  expect_open(s.c, 0);
  std::string again;
  for (int i = 0; i < 2000; i++) again += goaway(0, GHTTP_H2_NO_ERROR);
  return least([&]() { EXPECT_EQ(feed_quietly(s.c, again), GHTTP_OK); });
}

} // namespace

// A frame of the default largest size has room for the setting 2,730 times,
// and the open streams are read once for all of them.
TEST(H2StreamCost, ASettingNamedAgainInAFrameDoesNotReadTheStreamsAgain) {
  constexpr uint32_t kStreams = 32768;
  GHTTP_H2Limits lim = stream_limits(kStreams, 0);
  Side s(GHTTP_H2_SERVER, &lim);
  Block blk;
  s.feed(client_open() + settings_ack());
  s.feed(headers(1, blk(request_list("POST")), END_HEADERS));
  const std::string again = blk(request_list("POST"));
  for (uint32_t i = 1; i < kStreams; i++) s.feed(headers(2 * i + 1, again, END_HEADERS));
  expect_open(s.c, kStreams);
  auto cost = [&](uint32_t times) {
    const std::string bytes = raises_the_window(times);
    return least([&]() {
      for (int i = 0; i < 10; i++) EXPECT_EQ(feed_quietly(s.c, bytes), GHTTP_OK);
    });
  };
  const double once = cost(1);
  const double often = cost(2730);
  EXPECT_LT(often, once * 100) << "[check: h2 setting named again]";
}

TEST(H2StreamCost, ARepeatedGoawayDoesNotReadTheStreamsTheFirstOneEnded) {
  EXPECT_LT(repeated_goaway_with(512 * 64), repeated_goaway_with(512) * 8)
      << "[check: h2 goaway repeated]";
}

// Every identifier used is kept until enough of them can be dropped together,
// so what a connection holds is set by the streams that are open and
// remembered, not by how many it has had.
TEST(H2StreamCost, WhatAConnectionHoldsDoesNotGrowWithTheStreamsItHasHad) {
  for (uint32_t remembered : {0u, 100u}) {
    TrackingAllocator memory;
    GHTTP_H2Limits lim = stream_limits(10, remembered);
    Side s(GHTTP_H2_SERVER, &lim, memory.get());
    Block blk;
    s.feed(client_open() + settings_ack());
    s.feed(headers(1, blk(request_list("GET")), END_HEADERS | END_STREAM)
        + rst(1, GHTTP_H2_CANCEL));
    const std::string again = blk(request_list("GET"));
    uint32_t next = 3;
    auto open_and_reset = [&](int streams) {
      for (int done = 0; done < streams; done += 100) {
        std::string bytes;
        for (int i = 0; i < 100; i++, next += 2) {
          bytes += headers(next, again, END_HEADERS | END_STREAM) + rst(next, GHTTP_H2_CANCEL);
        }
        EXPECT_EQ(feed_quietly(s.c, bytes), GHTTP_OK);
      }
    };
    open_and_reset(1000);
    const size_t early = memory.live_bytes();
    open_and_reset(100000);
    EXPECT_LE(memory.live_bytes(), early + 4096)
        << remembered << " remembered [check: h2 identifiers kept]";
    expect_open(s.c, 0);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
