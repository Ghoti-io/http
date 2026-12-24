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
 * The WebSocket session; see ws_session.h.
 */

#include <ghoti.io/http/macros.h>

#include <ghoti.io/http/rate.h>
#include <ghoti.io/http/ws_session.h>

#include <ghoti.io/cutil/allocator.h>

#include <string.h>

/** The codec's room for one frame of @p n octets at its worst: compressed data can grow. */
#define FRAME_WORST(n) ((n) + (n) / 8 + 128 + GHTTP_WS_MAX_HEADER_LEN)
/**
 * Room in the codec's queue, past the output bound and one frame at its worst, for the
 * Pongs that a peer's Pings provoke, the Pings of this end, and the Close.
 */
#define CONTROL_SLACK ((size_t)1024)

struct GHTTP_WsSession {
  const GHTTP_Allocator * a;
  GHTTP_WsConn * c;
  uint32_t ping_ms;       // 0 for no Pings
  uint32_t idle_ms;       // 0 for no end
  uint32_t close_ms;
  GHTTP_WsPace frame_pace;
  GHTTP_WsPace write_pace;
  size_t output_max;
  size_t buffered_max;    // the codec's queue bound
  size_t quantum;
  uint64_t max_message;
  int client;
  int owns_transport;
  GHTTP_WsSessionReportFn report; // NULL for none
  void * report_ctx;
  uint64_t now;

  GHTTP_WsSessionPhase phase;

  // The delivery held, and the end.
  int held_set;
  int frame_by_message;   // the limit of a frame is that of a message
  int pump_after;         // a delivery was taken: more may be decodable with no octet
  GHTTP_WsDelivery held;
  int close_event_seen;   // the peer's Close was delivered by the codec
  int final_pending;      // an end with no Close event: one is to be made
  uint16_t final_code;
  int final_delivered;
  uint16_t end_code;      // 0 until it has ended

  // The closing handshake.
  int close_marked;       // a Close has been queued
  int we_closed_first;
  uint64_t close_off;     // the output offset the Close ends at
  uint64_t out_consumed;  // octets consumed so far
  int close_timer_on;
  uint64_t close_at;
  int drain_on;
  uint64_t drain_at;
  int drain_why;

  // Clocks of a peer that is being listened to.
  int held_app;           // a message's reader has not returned: decode no further
  int frozen;             // a delivery is held: the peer's clocks stand still
  uint64_t ping_at;
  uint64_t idle_at;
  int fr_on;
  GHTTP_Rate fr;

  // The output, when the transport is this session's.
  int wr_on;
  GHTTP_Rate wr;

  // Sending.
  int send_open;
  int send_binary;
  uint64_t send_total;
  GHTTP_WsUtf8 send_utf8;
};

static uint64_t min_u64(uint64_t a, uint64_t b) {
  return a < b ? a : b;
}

static size_t min_size(size_t a, size_t b) {
  return a < b ? a : b;
}

// ---- Creation ---------------------------------------------------------------

static uint64_t after(uint64_t now, uint32_t ms) {
  return ms == 0 ? GHTTP_NO_DEADLINE : ghttp_rate_add_sat(now, ms);
}

static void rearm_ping(GHTTP_WsSession * ws, uint64_t now) {
  ws->ping_at = after(now, ws->ping_ms);
}

static void rearm_idle(GHTTP_WsSession * ws, uint64_t now) {
  ws->idle_at = after(now, ws->idle_ms);
}

static void arm_peer_clocks(GHTTP_WsSession * ws, uint64_t now) {
  rearm_ping(ws, now);
  rearm_idle(ws, now);
}

void ghttp_ws_session_config_default(GHTTP_WsSessionConfig * config) {
  if (!config) {
    return;
  }
  static const GHTTP_WsPace pace = {.stall_ms = 30000,
      .grace_ms = 10000,
      .window_ms = 10000,
      .min_bytes_per_second = 1024};
  memset(config, 0, sizeof(*config));
  config->size = sizeof(*config);
  config->role = GHTTP_WS_SERVER;
  ghttp_ws_limits_default(&config->limits);
  config->limits.max_frame_payload = GHTTP_WS_SESSION_DEFAULT_MESSAGE_BYTES;
  config->limits.max_message_bytes = GHTTP_WS_SESSION_DEFAULT_MESSAGE_BYTES;
  config->compress_min_bytes = GHTTP_WS_SESSION_DEFAULT_COMPRESS_MIN;
  config->output_max_bytes = GHTTP_WS_SESSION_DEFAULT_OUTPUT_BYTES;
  config->owns_transport = 1;
  config->ping_ms = GHTTP_WS_SESSION_DEFAULT_PING_MS;
  config->idle_ms = GHTTP_WS_SESSION_DEFAULT_IDLE_MS;
  config->close_ms = GHTTP_WS_SESSION_DEFAULT_CLOSE_MS;
  config->frame_pace = pace;
  config->write_pace = pace;
}

static int pace_ok(const GHTTP_WsPace * pace) {
  return pace->stall_ms != 0 && pace->window_ms != 0;
}

static int config_ok(const GHTTP_WsSessionConfig * p) {
  const GHTTP_WsLimits * l = &p->limits;
  return (p->role == GHTTP_WS_SERVER || p->role == GHTTP_WS_CLIENT)
      && l->max_message_bytes != 0 && l->max_frame_payload != 0
      && l->max_fragments != 0 && l->max_control_per_interval != 0 && l->interval_ms != 0
      && (p->part_bytes == 0 || p->part_bytes >= GHTTP_WS_SESSION_PART_MIN)
      && p->output_max_bytes != 0 && p->output_max_bytes <= SIZE_MAX / 4
      && p->close_ms != 0 && pace_ok(&p->frame_pace)
      && (!p->owns_transport || pace_ok(&p->write_pace));
}

GHTTP_Result ghttp_ws_session_create(
    const GHTTP_WsSessionConfig * p, uint64_t now_ms, GHTTP_WsSession ** out) {
  if (out) {
    *out = NULL;
  }
  if (!p || !out || !config_ok(p)) {
    return GHTTP_ERR_INVALID;
  }
  GHTTP_WsLimits l = p->limits;
  const int frame_by_message = l.max_message_bytes <= l.max_frame_payload;
  l.max_frame_payload = min_u64(l.max_frame_payload, l.max_message_bytes);
  // A part is never larger than the frame it is cut from (and the codec takes no part
  // above half the address space).
  const size_t part =
      (size_t)min_u64(min_u64(p->part_bytes, l.max_frame_payload), (uint64_t)1 << 30);
  if (p->part_bytes != 0 && part < GHTTP_WS_SESSION_PART_MIN) {
    return GHTTP_ERR_INVALID;
  }
  const GHTTP_Allocator * a = p->allocator ? p->allocator : ghttp_allocator_default();
  GHTTP_WsSession * ws = gcu_allocator_malloc(a, sizeof(*ws));
  if (!ws) {
    return GHTTP_ERR_OOM;
  }
  memset(ws, 0, sizeof(*ws));
  ws->a = a;
  ws->ping_ms = p->ping_ms;
  ws->idle_ms = p->idle_ms;
  ws->close_ms = p->close_ms;
  ws->frame_by_message = frame_by_message;
  ws->frame_pace = p->frame_pace;
  ws->write_pace = p->write_pace;
  ws->output_max = p->output_max_bytes;
  ws->quantum = (size_t)min_u64(l.max_frame_payload, GHTTP_WS_SESSION_QUANTUM_MAX);
  // The data loop admits a frame while the queue is below the output bound, so
  // the codec must have room for one frame at its worst (compressed data can
  // grow) above that, and the margin past it belongs to the replies a peer
  // provokes and to the Close.
  ws->buffered_max = ws->output_max + FRAME_WORST(ws->quantum) + CONTROL_SLACK;
  ws->max_message = l.max_message_bytes;
  ws->client = p->role == GHTTP_WS_CLIENT;
  ws->owns_transport = p->owns_transport != 0;
  ws->report = p->report;
  ws->report_ctx = p->report_ctx;
  ws->now = now_ms;
  ws->phase = GHTTP_WS_SESSION_OPEN;

  l.max_buffered_bytes = ws->buffered_max;
  GHTTP_Result r = ghttp_ws_conn_create(a, p->role, &l, p->negotiated, &ws->c);
  if (r == GHTTP_OK && part != 0) {
    r = ghttp_ws_conn_set_streaming(ws->c, part);
  }
  if (r != GHTTP_OK) {
    ghttp_ws_session_destroy(ws);
    return r;
  }
  if (p->random) {
    ghttp_ws_conn_set_random(ws->c, p->random, p->random_ctx);
  }
  ghttp_ws_conn_tick(ws->c, now_ms);
  ghttp_ws_conn_set_compress_min(ws->c, p->compress_min_bytes);
  ghttp_ws_utf8_init(&ws->send_utf8);
  ghttp_rate_start(&ws->wr, now_ms, 0);
  arm_peer_clocks(ws, now_ms);
  *out = ws;
  return GHTTP_OK;
}

void ghttp_ws_session_destroy(GHTTP_WsSession * ws) {
  if (ws) {
    ghttp_ws_conn_destroy(ws->c);
    gcu_allocator_free(ws->a, ws);
  }
}

// ---- State ------------------------------------------------------------------

// Every call that carries the time: remember it, never going back, and renew the codec's count.
static void enter(GHTTP_WsSession * ws, uint64_t now) {
  if (now > ws->now) {
    ws->now = now;
  }
  ghttp_ws_conn_tick(ws->c, ws->now);
}

static size_t out_size(const GHTTP_WsSession * ws) {
  return ws->phase == GHTTP_WS_SESSION_ABORTED ? 0 : ghttp_ws_conn_output_size(ws->c);
}

static void tell(GHTTP_WsSession * ws, GHTTP_WsSessionReport what) {
  int detail = 0;
  if (what == GHTTP_WS_REPORT_STOPPED) {
    detail = ws->drain_why;
  } else if (what == GHTTP_WS_REPORT_TOO_BIG) {
    detail = (int)ghttp_ws_conn_size_limit(ws->c);
    if (detail == GHTTP_WS_SIZE_FRAME && ws->frame_by_message) {
      detail = GHTTP_WS_SIZE_MESSAGE; // The frame's limit was made from the message's.
    }
  }
  if (ws->report) {
    ws->report(ws->report_ctx, what, detail);
  }
}

// Nothing more is read as frames. A client that lingers has read them all.
static int is_over(const GHTTP_WsSession * ws) {
  return ws->phase >= GHTTP_WS_SESSION_LINGERING;
}

// Both Close frames were exchanged (RFC 6455 section 7.1.1): the server closes the
// transport, and a client that has one of its own leaves it that.
static void handshake_done(GHTTP_WsSession * ws) {
  ws->fr_on = 0;
  if (ws->client && ws->owns_transport) {
    ws->phase = GHTTP_WS_SESSION_LINGERING;
    ws->close_timer_on = 1;
    ws->close_at = ghttp_rate_add_sat(ws->now, ws->close_ms);
  } else {
    ws->phase = GHTTP_WS_SESSION_DONE;
    ws->close_timer_on = 0;
  }
}

static void end_event(GHTTP_WsSession * ws, uint16_t code) {
  if (ws->end_code == 0) {
    ws->end_code = code;
  }
  if (!ws->close_event_seen && !ws->final_pending) {
    ws->final_pending = 1;
    ws->final_code = code;
  }
}

static void abort_ws(GHTTP_WsSession * ws) {
  if (ws->phase == GHTTP_WS_SESSION_ABORTED) {
    return;
  }
  ws->phase = GHTTP_WS_SESSION_ABORTED;
  ws->close_timer_on = 0;
  ws->fr_on = 0;
  ws->wr_on = 0;
  ws->drain_on = 0;
  // A Close held for delivery is clean only if this end's answer left.
  if (ws->held_set && ws->held.type == GHTTP_WS_DELIVERY_CLOSE &&
      ws->out_consumed < ws->close_off) {
    ws->held.clean = 0;
  }
  end_event(ws, 1006);
}

// The output has started to wait: the write clocks run from now.
static void output_may_have_started(GHTTP_WsSession * ws) {
  if (ws->owns_transport && !ws->wr_on && out_size(ws) > 0) {
    // Each time output begins to wait the first window opens after the grace
    // period.
    ghttp_rate_set_grace(&ws->wr, ws->now, ws->write_pace.grace_ms);
    ghttp_rate_open_window(&ws->wr, ws->now);
    ws->wr_on = 1;
  }
}

// The codec failed: its Close is queued; the end is what it says.
static void codec_failed(GHTTP_WsSession * ws) {
  uint16_t code = 0;
  const char * why = NULL;
  const GHTTP_Result r = ghttp_ws_conn_error(ws->c, &code, &why);
  if (!is_over(ws)) {
    tell(ws,
        r == GHTTP_ERR_OOM                            ? GHTTP_WS_REPORT_OUT_OF_MEMORY
            : code == GHTTP_WS_CLOSE_MESSAGE_TOO_BIG   ? GHTTP_WS_REPORT_TOO_BIG
            : code == GHTTP_WS_CLOSE_POLICY_VIOLATION ? GHTTP_WS_REPORT_TOO_MANY
            : code == GHTTP_WS_CLOSE_INTERNAL_ERROR   ? GHTTP_WS_REPORT_INTERNAL
                                                      : GHTTP_WS_REPORT_PROTOCOL);
    ws->phase = GHTTP_WS_SESSION_DONE;
    ws->fr_on = 0;
    ws->close_timer_on = 0;
  }
  end_event(ws, code ? code : 1011);
}

// This end has sent its Close and awaits the peer's: the application has said
// it is finished (RFC 6455 section 7.1.1), so messages that were already on
// their way are not delivered. Holding one would stop the reading of the
// Close that is awaited, and the close timer would run out against a silence
// this end caused.
static int discarding(const GHTTP_WsSession * ws) {
  return ws->close_marked && ws->we_closed_first && ws->phase == GHTTP_WS_SESSION_CLOSING;
}

// What the codec has done since the last call that may have done it: queued a
// Close, finished the handshake, failed.
static void sync(GHTTP_WsSession * ws) {
  if (ws->phase == GHTTP_WS_SESSION_ABORTED) {
    return;
  }
  GHTTP_WsState st = ghttp_ws_conn_state(ws->c);
  if (st == GHTTP_WS_STATE_FAILED) {
    codec_failed(ws);
  } else if (st != GHTTP_WS_STATE_OPEN && !ws->close_marked) {
    ws->close_marked = 1;
    ws->close_off = ws->out_consumed + ghttp_ws_conn_output_size(ws->c);
    ws->we_closed_first = st == GHTTP_WS_STATE_CLOSING;
    if (st == GHTTP_WS_STATE_CLOSED && !is_over(ws)) {
      handshake_done(ws);
    } else if (ws->phase < GHTTP_WS_SESSION_CLOSING) {
      ws->phase = GHTTP_WS_SESSION_CLOSING;
    }
    // The close timer must not run against a hold of this end's own.
    if (discarding(ws) && ws->held_app) {
      ws->held_app = 0;
      ws->frozen = 0;
      if (ws->fr_on) {
        ghttp_rate_restart(&ws->fr, ws->now);
      }
      ws->pump_after = 1;
    }
    if (discarding(ws) && ws->held_set && ws->held.type == GHTTP_WS_DELIVERY_MESSAGE) {
      ws->held_set = 0;
      ws->frozen = 0;
      if (ws->fr_on) {
        ghttp_rate_restart(&ws->fr, ws->now);
      }
      ws->pump_after = 1;  // the peer's Close may be in the octets already given
    }
  } else if (st == GHTTP_WS_STATE_CLOSED && !is_over(ws)) {
    handshake_done(ws);
  }
  output_may_have_started(ws);
}

// ---- Receiving --------------------------------------------------------------

static void freeze(GHTTP_WsSession * ws) {
  ws->frozen = 1;
}

static void unfreeze(GHTTP_WsSession * ws, uint64_t now) {
  if (!ws->frozen) {
    return;
  }
  ws->frozen = 0;
  arm_peer_clocks(ws, now);
  if (ws->fr_on) {
    ghttp_rate_restart(&ws->fr, now);
  }
}

static void hold(GHTTP_WsSession * ws, const GHTTP_WsEvent * ev) {
  GHTTP_WsDelivery * h = &ws->held;
  memset(h, 0, sizeof(*h));
  h->size = sizeof(*h);
  if (ev->type == GHTTP_WS_EVENT_CLOSE) {
    h->type = GHTTP_WS_DELIVERY_CLOSE;
    h->code = ev->code;
    h->clean = 1;
    ws->close_event_seen = 1;
    if (ws->end_code == 0) {
      ws->end_code = ev->code;
    }
  } else {
    h->type = GHTTP_WS_DELIVERY_MESSAGE;
    h->binary = ev->type == GHTTP_WS_EVENT_BINARY;
    h->more = ev->more;
    h->fragments = ev->fragments;
    h->compressed = ev->compressed;
  }
  h->data = ev->data;
  h->len = ev->data_len;
  ws->held_set = 1;
  freeze(ws);
}

static void roll_frame(GHTTP_WsSession * ws) {
  ghttp_rate_roll(&ws->fr, ws->now, ws->frame_pace.window_ms,
      ws->frame_pace.min_bytes_per_second);
}

// Octets of the peer's frames were consumed: the frame clock and the quiet clocks.
static void frames_progress(GHTTP_WsSession * ws, int was_in, size_t n) {
  int now_in = ghttp_ws_conn_in_frame(ws->c);
  if (n > 0 && !was_in) {
    // A frame began in this call.
    ghttp_rate_start(&ws->fr, ws->now, ws->frame_pace.grace_ms);
    ws->fr_on = 1;
    ghttp_rate_progress(&ws->fr, ws->now, n);
  } else if (n > 0 && ws->fr_on) {
    roll_frame(ws);
    ghttp_rate_progress(&ws->fr, ws->now, n);
  }
  if (n > 0 && !now_in) {
    // The last octet taken ended a frame: the peer has spoken.
    ws->fr_on = 0;
    rearm_ping(ws, ws->now);
    rearm_idle(ws, ws->now);
  }
  if (!now_in) {
    ws->fr_on = 0;
  }
}

static void run_timers(GHTTP_WsSession * ws);

static void feed_inner(GHTTP_WsSession * ws, const uint8_t * data, size_t len, size_t * consumed) {
  *consumed = 0;
  ws->pump_after = 0;
  while (!ws->held_set && !ws->held_app && !is_over(ws)) {
    GHTTP_WsEvent ev;
    size_t used = 0;
    int was_in = ghttp_ws_conn_in_frame(ws->c);
    GHTTP_Result r = ghttp_ws_conn_feed(ws->c, data + *consumed, len - *consumed, &used, &ev);
    *consumed += used;
    if (r != GHTTP_OK) {
      sync(ws);
      codec_failed(ws);
      return;
    }
    frames_progress(ws, was_in, used);
    sync(ws);
    if (ev.type == GHTTP_WS_EVENT_NEED_MORE) {
      return;
    }
    if ((ev.type == GHTTP_WS_EVENT_TEXT || ev.type == GHTTP_WS_EVENT_BINARY) && discarding(ws)) {
      continue;
    }
    if (ev.type == GHTTP_WS_EVENT_TEXT || ev.type == GHTTP_WS_EVENT_BINARY
        || ev.type == GHTTP_WS_EVENT_CLOSE) {
      hold(ws, &ev);
      if (ev.type == GHTTP_WS_EVENT_CLOSE) {
        sync(ws);
      }
      return;
    }
    // A Ping (its Pong is queued) or a Pong: the peer's, and nobody's delivery.
  }
}

GHTTP_Result ghttp_ws_session_feed(GHTTP_WsSession * ws, uint64_t now_ms, const uint8_t * data,
    size_t len, size_t * consumed) {
  if (consumed) {
    *consumed = 0;
  }
  if (!ws || !consumed || (!data && len > 0)) {
    return GHTTP_ERR_INVALID;
  }
  enter(ws, now_ms);
  run_timers(ws);
  feed_inner(ws, data ? data : (const uint8_t *)"", len, consumed);
  return GHTTP_OK;
}

int ghttp_ws_session_wants_read(const GHTTP_WsSession * ws) {
  return ws && !ws->held_set && !ws->held_app && !is_over(ws);
}

int ghttp_ws_session_pending(const GHTTP_WsSession * ws) {
  return ws && ws->pump_after && !ws->held_set && !ws->held_app && !is_over(ws);
}

int ghttp_ws_session_has_delivery(const GHTTP_WsSession * ws) {
  return ws && (ws->held_set || (ws->final_pending && !ws->final_delivered));
}

int ghttp_ws_session_take(GHTTP_WsSession * ws, uint64_t now_ms, GHTTP_WsDelivery * event) {
  if (!event) {
    return 0;
  }
  memset(event, 0, sizeof(*event));
  event->size = sizeof(*event);
  if (!ws) {
    return 0;
  }
  enter(ws, now_ms);
  if (ws->held_set) {
    *event = ws->held;
    ws->held_set = 0;
    if (event->type == GHTTP_WS_DELIVERY_CLOSE) {
      ws->final_delivered = 1;
    }
    unfreeze(ws, ws->now);
    // The next delivery may be ready without another octet (a frame's end, a
    // part). It is not decoded here: the data just given is the codec's, valid
    // until the next feed, and the caller is not done with it.
    ws->pump_after = event->type == GHTTP_WS_DELIVERY_MESSAGE;
    return 1;
  }
  if (ws->final_pending && !ws->final_delivered) {
    ws->final_delivered = 1;
    event->type = GHTTP_WS_DELIVERY_CLOSE;
    event->code = ws->final_code;
    event->data = (const uint8_t *)"";
    return 1;
  }
  return 0;
}

void ghttp_ws_session_hold(GHTTP_WsSession * ws) {
  if (ws && ws->phase == GHTTP_WS_SESSION_OPEN) {
    ws->held_app = 1;
    freeze(ws);
  }
}

int ghttp_ws_session_waiting(const GHTTP_WsSession * ws) {
  return ws && ws->frozen && ws->phase == GHTTP_WS_SESSION_OPEN;
}

void ghttp_ws_session_release(GHTTP_WsSession * ws, uint64_t now_ms) {
  if (ws && ws->held_app) {
    enter(ws, now_ms);
    ws->held_app = 0;
    unfreeze(ws, ws->now);
    ws->pump_after = 1;
  }
}

// ---- Output -----------------------------------------------------------------

const uint8_t * ghttp_ws_session_output(const GHTTP_WsSession * ws, size_t * len) {
  if (!ws || !len) {
    return NULL;
  }
  if (ws->phase == GHTTP_WS_SESSION_ABORTED) {
    *len = 0;
    return NULL;
  }
  return ghttp_ws_conn_output(ws->c, len);
}

size_t ghttp_ws_session_output_size(const GHTTP_WsSession * ws) {
  return ws ? out_size(ws) : 0;
}

static void roll_write(GHTTP_WsSession * ws, uint64_t now) {
  if (ws->wr_on && !ws->wr.failed) {
    ghttp_rate_roll(&ws->wr, now, ws->write_pace.window_ms,
        ws->write_pace.min_bytes_per_second);
  }
}

GHTTP_Result ghttp_ws_session_output_consume(GHTTP_WsSession * ws, uint64_t now_ms, size_t n) {
  if (!ws) {
    return GHTTP_ERR_INVALID;
  }
  enter(ws, now_ms);
  if (n > out_size(ws)) {
    return GHTTP_ERR_INVALID;
  }
  if (n == 0) {
    return GHTTP_OK;
  }
  roll_write(ws, ws->now);
  if (ws->wr_on) {
    ghttp_rate_progress(&ws->wr, ws->now, n);
  }
  ghttp_ws_conn_output_consume(ws->c, n);
  ws->out_consumed += n;
  if (ghttp_ws_conn_output_size(ws->c) == 0) {
    ws->wr_on = 0;
  }
  // The peer owes an answer to a Close from the moment ours has left.
  if (ws->close_marked && ws->we_closed_first && !ws->close_timer_on
      && ws->phase == GHTTP_WS_SESSION_CLOSING && ws->out_consumed >= ws->close_off) {
    ws->close_timer_on = 1;
    ws->close_at = ghttp_rate_add_sat(ws->now, ws->close_ms);
  }
  return GHTTP_OK;
}

// ---- Sending ----------------------------------------------------------------

int ghttp_ws_session_room(const GHTTP_WsSession * ws) {
  return ws && ws->phase < GHTTP_WS_SESSION_ABORTED
      && ghttp_ws_conn_output_size(ws->c) < ws->output_max;
}

// A codec call returned @p r: if it left the connection failed, that is the end.
static GHTTP_Result after_send(GHTTP_WsSession * ws, GHTTP_Result r) {
  sync(ws);
  return r;
}

GHTTP_Result ghttp_ws_session_send(GHTTP_WsSession * ws, uint64_t now_ms, int binary,
    const uint8_t * data, size_t len, int end, size_t * accepted) {
  if (accepted) {
    *accepted = 0;
  }
  if (!ws || !accepted || (!data && len > 0)) {
    return GHTTP_ERR_INVALID;
  }
  enter(ws, now_ms);
  binary = binary != 0;
  end = end != 0;
  if (ws->phase != GHTTP_WS_SESSION_OPEN
      || ghttp_ws_conn_state(ws->c) != GHTTP_WS_STATE_OPEN) {
    return GHTTP_ERR_INVALID;
  }
  if (ws->send_open && ws->send_binary != binary) {
    return GHTTP_ERR_INVALID;
  }
  if (len == 0 && !end) {
    return GHTTP_OK;
  }
  if (!ws->send_open) {
    ws->send_total = 0;
    ghttp_ws_utf8_init(&ws->send_utf8);
  }
  if (len > ws->max_message || ws->send_total > ws->max_message - len) {
    return GHTTP_ERR_LIMIT;
  }
  if (!binary) {
    // The whole call before any of it: nothing is queued from text that is not UTF-8.
    GHTTP_WsUtf8 v = ws->send_utf8;
    if (len > 0 && ghttp_ws_utf8_feed(&v, data, len) != GHTTP_OK) {
      return GHTTP_ERR_INVALID;
    }
    if (end && !ghttp_ws_utf8_complete(&v)) {
      return GHTTP_ERR_INVALID;
    }
  }
  GHTTP_WsMessageType type = binary ? GHTTP_WS_MESSAGE_BINARY : GHTTP_WS_MESSAGE_TEXT;
  size_t off = 0;
  GHTTP_Result result = GHTTP_OK;
  for (;;) {
    if (ghttp_ws_conn_output_size(ws->c) >= ws->output_max) {
      break;
    }
    size_t n = min_size(len - off, ws->quantum);
    int last = off + n == len;
    int fin = last && end;
    // An empty message may come with no data at all.
    const uint8_t * at = data == NULL ? NULL : data + off;
    GHTTP_Result r;
    if (!ws->send_open && fin) {
      r = ghttp_ws_conn_send_message(ws->c, type, at, n);
    } else {
      r = ghttp_ws_conn_send_fragment(ws->c, type, at, n, fin);
    }
    if (r != GHTTP_OK) {
      result = after_send(ws, r);
      break;
    }
    if (!binary && n > 0) {
      (void)ghttp_ws_utf8_feed(&ws->send_utf8, at, n);
    }
    ws->send_total += n;
    ws->send_open = !fin;
    ws->send_binary = binary;
    off += n;
    *accepted = off;
    if (fin) {
      ghttp_ws_utf8_init(&ws->send_utf8);
    }
    if (last) {
      break;
    }
  }
  sync(ws);
  return result;
}

// A Ping is queued only while the margin keeps room for the Pong a peer's Ping
// provokes and for the Close, which cannot be refused.
static int ping_room(const GHTTP_WsSession * ws, size_t len) {
  const size_t header = ws->client ? 6 : 2;
  const size_t reserve = 2 * (header + GHTTP_WS_MAX_CONTROL_PAYLOAD);
  return ghttp_ws_conn_output_size(ws->c) + header + len + reserve <= ws->buffered_max;
}

GHTTP_Result ghttp_ws_session_ping(
    GHTTP_WsSession * ws, uint64_t now_ms, const uint8_t * data, size_t len) {
  if (!ws || (!data && len > 0)) {
    return GHTTP_ERR_INVALID;
  }
  enter(ws, now_ms);
  if (ghttp_ws_session_ended(ws) || len > GHTTP_WS_MAX_CONTROL_PAYLOAD) {
    return GHTTP_ERR_INVALID;
  }
  if (!ping_room(ws, len)) {
    return GHTTP_ERR_LIMIT;
  }
  return after_send(ws, ghttp_ws_conn_send_ping(ws->c, data, len));
}

GHTTP_Result ghttp_ws_session_close(GHTTP_WsSession * ws, uint64_t now_ms, uint16_t code,
    const uint8_t * reason, size_t reason_len) {
  if (!ws || (!reason && reason_len > 0)) {
    return GHTTP_ERR_INVALID;
  }
  enter(ws, now_ms);
  if (ghttp_ws_session_ended(ws)) {
    return GHTTP_ERR_INVALID;
  }
  return after_send(ws, ghttp_ws_conn_close(ws->c, code, reason, reason_len));
}

// ---- Clocks -----------------------------------------------------------------

// Close with a code of our own: the same as the application's, from a clock.
static void close_for(GHTTP_WsSession * ws, uint16_t code, const char * reason) {
  if (ws->phase == GHTTP_WS_SESSION_OPEN && ghttp_ws_conn_state(ws->c) == GHTTP_WS_STATE_OPEN
      && ghttp_ws_conn_close(ws->c, code, reason, strlen(reason)) == GHTTP_OK) {
    sync(ws);
  } else {
    // A Close that cannot be queued leaves nothing to wait for.
    abort_ws(ws);
  }
}

static void stop_lingering(GHTTP_WsSession * ws) {
  ws->phase = GHTTP_WS_SESSION_DONE;
  ws->close_timer_on = 0;
}

static int peer_clocks_run(const GHTTP_WsSession * ws) {
  return !ws->frozen && ws->phase == GHTTP_WS_SESSION_OPEN;
}

static void run_timers(GHTTP_WsSession * ws) {
  uint64_t now = ws->now;
  // Output the peer does not take.
  if (ws->wr_on && out_size(ws) > 0) {
    roll_write(ws, now);
    if (ws->wr.failed || now >= ghttp_rate_stall_at(&ws->wr, ws->write_pace.stall_ms)) {
      tell(ws, GHTTP_WS_REPORT_SLOW_WRITE);
      abort_ws(ws);
    }
  }
  if (ws->phase == GHTTP_WS_SESSION_ABORTED) {
    return;
  }
  if (ws->drain_on && now >= ws->drain_at) {
    tell(ws, GHTTP_WS_REPORT_STOPPED);
    abort_ws(ws);
    return;
  }
  if (ws->close_timer_on && ws->phase == GHTTP_WS_SESSION_CLOSING && now >= ws->close_at) {
    tell(ws, GHTTP_WS_REPORT_NO_CLOSE);
    abort_ws(ws);
    return;
  }
  if (ws->phase == GHTTP_WS_SESSION_LINGERING && now >= ws->close_at) {
    // The server has had its time to close. Nothing went wrong.
    stop_lingering(ws);
  }
  // A frame that is taking too long.
  if (ws->fr_on && !ws->frozen && !is_over(ws)) {
    roll_frame(ws);
    if (ws->fr.failed || now >= ghttp_rate_stall_at(&ws->fr, ws->frame_pace.stall_ms)) {
      ws->fr_on = 0;
      tell(ws, GHTTP_WS_REPORT_SLOW_FRAME);
      close_for(ws, 1008, "too slow");
      if (ws->phase == GHTTP_WS_SESSION_ABORTED) {
        return;
      }
    }
  }
  if (peer_clocks_run(ws) && !ws->fr_on) {
    if (now >= ws->idle_at) {
      tell(ws, GHTTP_WS_REPORT_IDLE);
      close_for(ws, 1000, "idle");
    }
    // Each clock that has run out changes state or moves its own time, so a
    // deadline is never left in the past.
    if (peer_clocks_run(ws) && now >= ws->ping_at) {
      tell(ws, GHTTP_WS_REPORT_PING);
      if (ping_room(ws, 0)) {
        (void)ghttp_ws_conn_send_ping(ws->c, NULL, 0);
        sync(ws);
      }
      ws->ping_at = ghttp_rate_add_sat(ws->ping_at, ws->ping_ms);
      if (ws->ping_at <= now) {
        ws->ping_at = ghttp_rate_add_sat(now, ws->ping_ms);
      }
    }
  }
  output_may_have_started(ws);
}

void ghttp_ws_session_tick(GHTTP_WsSession * ws, uint64_t now_ms) {
  if (!ws) {
    return;
  }
  enter(ws, now_ms);
  run_timers(ws);
}

uint64_t ghttp_ws_session_next_deadline(const GHTTP_WsSession * ws) {
  if (!ws || ws->phase == GHTTP_WS_SESSION_ABORTED) {
    return GHTTP_NO_DEADLINE;
  }
  uint64_t d = GHTTP_NO_DEADLINE;
  if (ws->wr_on && ghttp_ws_conn_output_size(ws->c) > 0) {
    d = ws->wr.failed ? ws->now
                      : min_u64(ghttp_rate_stall_at(&ws->wr, ws->write_pace.stall_ms),
                            ghttp_rate_window_end(&ws->wr, ws->write_pace.window_ms));
  }
  if (ws->drain_on) {
    d = min_u64(d, ws->drain_at);
  }
  if (ws->close_timer_on) {
    d = min_u64(d, ws->close_at);
  }
  if (ws->fr_on && !ws->frozen && !is_over(ws)) {
    d = min_u64(d, ws->fr.failed ? ws->now
                                 : min_u64(ghttp_rate_stall_at(&ws->fr, ws->frame_pace.stall_ms),
                                       ghttp_rate_window_end(&ws->fr, ws->frame_pace.window_ms)));
  }
  if (peer_clocks_run(ws) && !ws->fr_on) {
    d = min_u64(d, min_u64(ws->idle_at, ws->ping_at));
  }
  return d;
}

// ---- Ends -------------------------------------------------------------------

void ghttp_ws_session_shutdown(
    GHTTP_WsSession * ws, uint64_t now_ms, uint64_t deadline_ms, int why) {
  if (!ws) {
    return;
  }
  enter(ws, now_ms);
  if (ws->phase == GHTTP_WS_SESSION_ABORTED) {
    return;
  }
  if (!ws->drain_on || deadline_ms < ws->drain_at) {
    ws->drain_on = 1;
    ws->drain_at = deadline_ms;
    ws->drain_why = why;
  }
  if (ws->phase == GHTTP_WS_SESSION_OPEN) {
    close_for(ws, 1001, "going away");
  } else if (ws->phase == GHTTP_WS_SESSION_LINGERING) {
    stop_lingering(ws);
  }
  run_timers(ws);
}

void ghttp_ws_session_abort(GHTTP_WsSession * ws, uint64_t now_ms) {
  if (ws) {
    enter(ws, now_ms);
    abort_ws(ws);
  }
}

void ghttp_ws_session_input_ended(GHTTP_WsSession * ws, uint64_t now_ms) {
  if (!ws) {
    return;
  }
  enter(ws, now_ms);
  if (ws->phase == GHTTP_WS_SESSION_LINGERING) {
    stop_lingering(ws);
  } else if (!is_over(ws)) {
    tell(ws, GHTTP_WS_REPORT_PEER_ENDED);
    abort_ws(ws);
  }
}

void ghttp_ws_session_peer_half_closed(GHTTP_WsSession * ws, uint64_t now_ms) {
  if (!ws) {
    return;
  }
  enter(ws, now_ms);
  if (ws->phase == GHTTP_WS_SESSION_LINGERING) {
    stop_lingering(ws);
  } else if (!is_over(ws)) {
    tell(ws, GHTTP_WS_REPORT_PEER_ENDED);
    ws->phase = GHTTP_WS_SESSION_DONE;
    ws->fr_on = 0;
    ws->close_timer_on = 0;
    end_event(ws, 1006);
  }
}

void ghttp_ws_session_out_of_memory(GHTTP_WsSession * ws, uint64_t now_ms) {
  if (!ws) {
    return;
  }
  enter(ws, now_ms);
  if (!is_over(ws)) {
    tell(ws, GHTTP_WS_REPORT_OUT_OF_MEMORY);
  }
  if (ws->phase == GHTTP_WS_SESSION_OPEN && ghttp_ws_conn_state(ws->c) == GHTTP_WS_STATE_OPEN) {
    close_for(ws, 1011, "out of memory");
    if (ws->phase < GHTTP_WS_SESSION_DONE) {
      ws->phase = GHTTP_WS_SESSION_DONE;
    }
    end_event(ws, 1011);
  } else {
    abort_ws(ws);
  }
}

GHTTP_WsSessionPhase ghttp_ws_session_phase(const GHTTP_WsSession * ws) {
  return ws ? ws->phase : GHTTP_WS_SESSION_ABORTED;
}

int ghttp_ws_session_ended(const GHTTP_WsSession * ws) {
  return !ws || ws->phase == GHTTP_WS_SESSION_ABORTED || ws->final_pending
      || ws->final_delivered;
}

uint16_t ghttp_ws_session_end_code(const GHTTP_WsSession * ws) {
  return ws && ws->end_code != 0 ? ws->end_code : GHTTP_WS_CLOSE_ABNORMAL;
}

int ghttp_ws_session_in_frame(const GHTTP_WsSession * ws) {
  return ws && ghttp_ws_conn_in_frame(ws->c);
}
