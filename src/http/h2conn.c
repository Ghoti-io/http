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
 * The HTTP/2 connection: stream and connection state machines, SETTINGS, flow
 * control, GOAWAY and RST_STREAM generation, and the abuse limits.
 *
 * Reference: RFC 9113 sections 3.4, 4 to 6 and 8, and the 2023 rapid-reset and
 * CONTINUATION-flood advisories for the limits the RFC leaves open.
 *
 * Every decision is taken on a whole frame, never on how many bytes a call
 * happened to deliver, so the events and the output are the same however the
 * input is cut.
 */

#include <ghoti.io/http/macros.h>
#include <ghoti.io/http/h2conn.h>
#include <ghoti.io/http/hpack.h>
#include "h2_internal.h"
#include "http_internal.h"
#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/security/secret.h>
#include <string.h>

typedef enum { HOW_SENT_RST, HOW_RECV_RST, HOW_ENDED } ClosedHow;

/**
 * What is known of one stream identifier that has been used. `ref` is, while
 * the stream is open, the place of its record in the stream table; after it,
 * KNOWN_CLOSED plus how it ended; and KNOWN_FORGOTTEN once max_closed_streams
 * others have closed since. A place is always below KNOWN_CLOSED, because
 * there are only 2^30 identifiers of each parity.
 */
typedef struct Known {
  uint32_t id;
  uint32_t ref;
} Known;

#define KNOWN_CLOSED 0x80000000u
#define KNOWN_FORGOTTEN UINT32_MAX

typedef struct Stream {
  uint32_t id;
  bool local_ended;   // END_STREAM sent
  bool remote_ended;  // END_STREAM received
  uint8_t mode;
  bool got_headers;   // the peer's request, or final response, has arrived
  bool sent_headers;  // this side's final response (server); always true at a client
  bool is_head;       // a client's request was HEAD
  bool connect;
  bool no_content;    // a response to HEAD, or a 204 or 304: DATA is an error
  bool has_length;
  uint64_t length;
  uint64_t received;
  // The send window less the peer's SETTINGS_INITIAL_WINDOW_SIZE, so that a
  // change of that setting moves every stream's window (section 6.9.2) without
  // a visit to each: stream_send_window().
  int64_t send_offset;
  int64_t recv_window;
  uint64_t recv_unreturned;  // received and consumed, credit not yet sent
  // Manual flow control: octets received whose connection credit, and whose
  // stream credit, the application has not yet given back. They are separate
  // so that connection credit can go back when a body is buffered and stream
  // credit when it is consumed.
  uint64_t recv_conn_held;
  uint64_t recv_stream_held;
} Stream;

typedef enum { KIND_NEW, KIND_EXISTING, KIND_DISCARD } BlockKind;
typedef enum { SS_IDLE, SS_ACTIVE, SS_CLOSED } StreamClass;

struct GHTTP_H2Conn {
  const GHTTP_Allocator * allocator;
  GHTTP_H2Role role;
  GHTTP_H2Limits limits;

  // Failure (sticky).
  GHTTP_Result failed;
  uint32_t err_code;
  const char * err_reason;

  // Input.
  size_t preface_pos;      // server: preface octets matched
  bool settings_received;  // the peer's first frame has been seen
  bool settings_done;      // and has arrived whole
  uint64_t in_total;       // octets of the peer's input used
  GHTTP_Buffer * in;       // the frame being gathered: header, then payload
  bool have_header;
  GHTTP_H2FrameHeader hdr;
  bool hdr_stream_error;   // the header showed a stream error (payload still read)
  GHTTP_H2FrameError hdr_err;
  bool frame_done;         // the last frame's bytes are still lent to the caller

  // Header block being gathered.
  bool hb_active;
  BlockKind hb_kind;
  uint32_t hb_stream;
  bool hb_end_stream;
  uint32_t hb_frames;
  uint64_t hb_wire;        // octets of the block's whole frames, headers included
  GHTTP_Buffer * hb;

  // Output.
  GHTTP_Buffer * out;
  GHTTP_Buffer * enc_buf;

  // Header compression and messages.
  GHTTP_HpackDecoder * dec;
  GHTTP_HpackEncoder * enc;
  GHTTP_Headers * list;       // the decoded list, until the next decode
  GHTTP_Headers * send_list;  // what is about to be encoded
  GHTTP_Request * req;
  bool req_withheld;          // the last HEADERS opened an oversize request: none is kept
  GHTTP_Response * resp;
  GHTTP_Headers * trailers;
  GHTTP_H2MsgInfo info;

  // Streams.
  Stream * streams;           // the open ones, in no order
  size_t nstreams;
  size_t cap_streams;
  Known * known;              // open, closed and forgotten, in the order of their ids
  size_t n_known;
  size_t cap_known;
  size_t n_forgotten;         // entries of known that are KNOWN_FORGOTTEN
  uint32_t * closed;          // a ring of the ids remembered as closed, oldest first
  size_t closed_head;
  size_t closed_count;
  uint32_t highest_peer_id;   // the highest stream id the peer has used (idle below it no more)
  uint32_t last_peer_id;      // the highest stream accepted for processing: the GOAWAY id
  uint32_t closed_evicted_max;  // the highest stream id the closed ring has forgotten
  uint32_t next_local_id;     // a client's next stream
  uint32_t * unprocessed;     // a client's streams the peer's GOAWAY left unanswered
  size_t unprocessed_head;    // the next to report; they are in ascending order
  size_t n_unprocessed;
  size_t cap_unprocessed;

  // Settings.
  GHTTP_H2Settings peer;
  GHTTP_H2Settings local;
  bool local_acked;
  uint32_t recv_initial;   // the initial receive window streams are given now
  bool send_top_known;     // send_top holds, until this SETTINGS frame ends
  int64_t send_top;        // the largest send_offset of any stream

  // Windows (signed: a SETTINGS change can make a send window negative).
  int64_t send_window;
  int64_t recv_window;
  uint64_t recv_unreturned;

  // GOAWAY.
  bool goaway_sent;
  uint32_t goaway_sent_last;
  bool goaway_received;
  uint32_t goaway_received_last;

  // Abuse counters.
  bool clock_started;
  uint64_t interval_start;
  uint32_t n_settings;
  uint32_t n_ping;
  uint32_t n_rst;
  uint32_t n_empty_data;
  uint32_t n_priority;
  uint32_t n_extension;
  uint32_t n_ignored_wu;

  GHTTP_H2Counts counts;  // RST_STREAM and GOAWAY frames, for the caller

  GHTTP_H2ExtensionFn ext_fn;
  void * ext_ctx;

  GHTTP_H2Event ev;
};

// ---------------------------------------------------------------------------
// Settings and limits
// ---------------------------------------------------------------------------

void ghttp_h2_settings_default(GHTTP_H2Settings * s) {
  if (!s) {
    return;
  }
  memset(s, 0, sizeof(*s));
  s->size = sizeof(*s);
  s->header_table_size = 4096;
  s->enable_push = 1;
  s->max_concurrent_streams = UINT32_MAX;
  s->initial_window_size = GHTTP_H2_DEFAULT_WINDOW;
  s->max_frame_size = GHTTP_H2_DEFAULT_MAX_FRAME_SIZE;
  s->max_header_list_size = UINT32_MAX;
  s->enable_connect_protocol = 0;
}

void ghttp_h2_limits_default(GHTTP_H2Limits * l) {
  if (!l) {
    return;
  }
  memset(l, 0, sizeof(*l));
  l->size = sizeof(*l);
  l->max_frame_size = GHTTP_H2_DEFAULT_MAX_FRAME_SIZE;
  l->max_header_list_bytes = GHTTP_H2_DEFAULT_MAX_HEADER_LIST_BYTES;
  l->max_table_size = GHTTP_H2_DEFAULT_MAX_TABLE_SIZE;
  l->max_concurrent_streams = GHTTP_H2_DEFAULT_MAX_CONCURRENT_STREAMS;
  l->initial_window_size = GHTTP_H2_DEFAULT_WINDOW;
  l->connection_window = GHTTP_H2_DEFAULT_WINDOW;
  l->max_encoder_table_size = GHTTP_H2_DEFAULT_MAX_TABLE_SIZE;
  l->max_header_block_bytes = GHTTP_H2_DEFAULT_MAX_HEADER_BLOCK_BYTES;
  l->max_continuation_frames = GHTTP_H2_DEFAULT_MAX_CONTINUATION_FRAMES;
  l->max_header_count = GHTTP_H2_DEFAULT_MAX_HEADER_COUNT;
  l->max_field_bytes = GHTTP_H2_DEFAULT_MAX_FIELD_BYTES;
  l->max_body_bytes = GHTTP_H2_DEFAULT_MAX_BODY_BYTES;
  l->max_buffered_bytes = GHTTP_H2_DEFAULT_MAX_BUFFERED_BYTES;
  l->max_streams = GHTTP_H2_DEFAULT_MAX_STREAMS;
  l->max_closed_streams = GHTTP_H2_DEFAULT_MAX_CLOSED_STREAMS;
  l->max_settings_per_interval = GHTTP_H2_DEFAULT_MAX_SETTINGS_PER_INTERVAL;
  l->max_ping_per_interval = GHTTP_H2_DEFAULT_MAX_PING_PER_INTERVAL;
  l->max_rst_per_interval = GHTTP_H2_DEFAULT_MAX_RST_PER_INTERVAL;
  l->max_empty_data_frames = GHTTP_H2_DEFAULT_MAX_EMPTY_DATA_FRAMES;
  l->max_priority_per_interval = GHTTP_H2_DEFAULT_MAX_PRIORITY_PER_INTERVAL;
  l->max_extension_per_interval = GHTTP_H2_DEFAULT_MAX_EXTENSION_PER_INTERVAL;
  l->max_ignored_window_updates_per_interval =
      GHTTP_H2_DEFAULT_MAX_IGNORED_WINDOW_UPDATES_PER_INTERVAL;
  l->interval_ms = GHTTP_H2_DEFAULT_INTERVAL_MS;
  l->enable_connect_protocol = 0;
  l->max_protocol_bytes = GHTTP_H2_DEFAULT_MAX_PROTOCOL_BYTES;
  l->max_cookie_fields = GHTTP_H2_DEFAULT_MAX_COOKIE_FIELDS;
}

// ---------------------------------------------------------------------------
// Failure
// ---------------------------------------------------------------------------

/** The last stream id a GOAWAY may carry now: never higher than one already sent (section 6.8). */
static uint32_t goaway_id(const GHTTP_H2Conn * c) {
  return c->goaway_sent && c->goaway_sent_last < c->last_peer_id
      ? c->goaway_sent_last : c->last_peer_id;
}

/**
 * Whether a GOAWAY the caller asked for, with @p debug_len octets of debug
 * data, fits under max_buffered_bytes. One without debug data always does:
 * ending a connection must never be refused for want of room, and it is a
 * fixed 17 octets the caller, not the peer, chose to send.
 */
static bool goaway_fits(const GHTTP_H2Conn * c, size_t debug_len) {
  if (debug_len == 0) {
    return true;
  }
  size_t out = ghttp_buffer_size(c->out);
  size_t frame = GHTTP_H2_FRAME_HEADER_SIZE + 8 + debug_len;
  return out <= c->limits.max_buffered_bytes
      && frame <= c->limits.max_buffered_bytes - out;
}

/** One more frame that carried @p code. */
static void count_code(uint64_t * counts, uint32_t code) {
  counts[code < GHTTP_H2_COUNT_CODES - 1 ? code : GHTTP_H2_COUNT_CODES - 1]++;
}

/** End the connection: record why, queue GOAWAY. Always returns @p r. */
static GHTTP_Result conn_fail(GHTTP_H2Conn * c, uint32_t code,
    const char * reason, GHTTP_Result r) {
  if (c->failed == GHTTP_OK) {
    c->failed = r;
    c->err_code = code;
    c->err_reason = reason;
    // Best effort: if even this cannot be allocated the connection is closed
    // without it.
    uint32_t last = goaway_id(c);
    if (ghttp_h2_write_goaway(c->out, last, code, reason, strlen(reason))
        == GHTTP_OK) {
      count_code(c->counts.goaways_sent, code);
    }
    c->goaway_sent = true;
    c->goaway_sent_last = last;
  }
  return c->failed;
}

static GHTTP_Result oom(GHTTP_H2Conn * c) {
  return conn_fail(c, GHTTP_H2_INTERNAL_ERROR, "out of memory", GHTTP_ERR_OOM);
}

static GHTTP_Result calm(GHTTP_H2Conn * c, const char * why) {
  return conn_fail(c, GHTTP_H2_ENHANCE_YOUR_CALM, why, GHTTP_ERR_LIMIT);
}

static GHTTP_Result proto(GHTTP_H2Conn * c, const char * why) {
  return conn_fail(c, GHTTP_H2_PROTOCOL_ERROR, why, GHTTP_ERR_CORRUPT);
}

/** Queued output has grown past the limit: the peer is not draining, or is
 *  provoking replies faster than they can be sent. */
static GHTTP_Result check_output(GHTTP_H2Conn * c) {
  if (ghttp_buffer_size(c->out) > c->limits.max_buffered_bytes) {
    return calm(c, "too much output queued");
  }
  return GHTTP_OK;
}

// ---------------------------------------------------------------------------
// Streams
// ---------------------------------------------------------------------------

static bool peer_initiated(const GHTTP_H2Conn * c, uint32_t id) {
  return c->role == GHTTP_H2_SERVER ? (id & 1u) != 0 : (id & 1u) == 0;
}

/*
 * How the streams are kept. A peer chooses which streams it opens, resets and
 * writes to, in what order, and an application may allow a great many at once,
 * so no frame may cost a walk over them.
 *
 * `known` has an entry for each identifier used. Identifiers only rise, so an
 * entry is added at the end and one is found by halving; an entry is never
 * taken out of the middle, only marked, and the marked ones are swept out
 * together when they are a quarter of the array (known_reserve()). The records
 * of the open streams are packed in `streams`; the last fills the place of one
 * that closes.
 *
 * So `nstreams` is the number of open streams, exactly, and there is no second
 * count to keep in step with it. It is also the number the limit of either
 * side is about: a server opens no stream and a client accepts none (push is
 * refused), so every stream in the table was opened by the same side.
 */

/** Where @p id is in `known`, or where it would be. */
static size_t known_index(const GHTTP_H2Conn * c, uint32_t id) {
  size_t lo = 0;
  size_t hi = c->n_known;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (c->known[mid].id < id) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

static Known * known_find(const GHTTP_H2Conn * c, uint32_t id) {
  size_t i = known_index(c, id);
  return i < c->n_known && c->known[i].id == id ? &c->known[i] : NULL;
}

static Stream * stream_find(GHTTP_H2Conn * c, uint32_t id) {
  Known * k = known_find(c, id);
  return k && k->ref < KNOWN_CLOSED ? &c->streams[k->ref] : NULL;
}

static const Stream * stream_find_const(const GHTTP_H2Conn * c, uint32_t id) {
  return stream_find((GHTTP_H2Conn *)c, id);
}

/** Whether how @p id closed is remembered; @p how is then what happened. */
static bool closed_find(const GHTTP_H2Conn * c, uint32_t id, ClosedHow * how) {
  const Known * k = known_find(c, id);
  if (!k || k->ref < KNOWN_CLOSED || k->ref == KNOWN_FORGOTTEN) {
    return false;
  }
  *how = (ClosedHow)(k->ref - KNOWN_CLOSED);
  return true;
}

/** Room for one more identifier; known_add() cannot then fail. */
static GHTTP_Result known_reserve(GHTTP_H2Conn * c) {
  if (c->n_known < c->cap_known) {
    return GHTTP_OK;
  }
  if (c->n_forgotten > c->cap_known / 4) {
    // Each sweep makes room for as many identifiers as a quarter of what it
    // reads, so its cost is a constant for each stream opened.
    size_t kept = 0;
    for (size_t i = 0; i < c->n_known; i++) {
      if (c->known[i].ref != KNOWN_FORGOTTEN) {
        c->known[kept++] = c->known[i];
      }
    }
    c->n_known = kept;
    c->n_forgotten = 0;
    return GHTTP_OK;
  }
  void * p = c->known;
  GHTTP_Result r = ghttp_reserve(
      c->allocator, &p, &c->cap_known, c->n_known + 1, sizeof(Known), 8);
  c->known = p;
  return r;
}

/** Add @p id, higher than every one before it. */
static Known * known_add(GHTTP_H2Conn * c, uint32_t id, uint32_t ref) {
  Known * k = &c->known[c->n_known++];
  k->id = id;
  k->ref = ref;
  return k;
}

static void known_forget(GHTTP_H2Conn * c, Known * k) {
  k->ref = KNOWN_FORGOTTEN;
  c->n_forgotten++;
  if (k->id > c->closed_evicted_max) {
    c->closed_evicted_max = k->id;
  }
}

/** Remember how the stream of @p k, no longer in the table, ended. */
static void closed_add(GHTTP_H2Conn * c, Known * k, ClosedHow how) {
  size_t cap = c->limits.max_closed_streams;
  if (cap == 0) {
    known_forget(c, k);
    return;
  }
  if (c->closed_count == cap) {
    known_forget(c, known_find(c, c->closed[c->closed_head]));  // the oldest
    c->closed_head = (c->closed_head + 1) % cap;
    c->closed_count--;
  }
  c->closed[(c->closed_head + c->closed_count) % cap] = k->id;
  c->closed_count++;
  k->ref = KNOWN_CLOSED + (uint32_t)how;
}

/** A closed stream the ring has forgotten (or never could keep): it was open once. */
static bool closed_forgotten(const GHTTP_H2Conn * c, uint32_t id) {
  return id <= c->closed_evicted_max;
}

static StreamClass classify(GHTTP_H2Conn * c, uint32_t id, Stream ** out) {
  Stream * s = stream_find(c, id);
  if (s) {
    if (out) {
      *out = s;
    }
    return SS_ACTIVE;
  }
  if (peer_initiated(c, id)) {
    // At a client the peer's (even) streams are pushes, never opened here.
    return id > c->highest_peer_id ? SS_IDLE : SS_CLOSED;
  }
  if (c->role == GHTTP_H2_CLIENT) {
    return id < c->next_local_id ? SS_CLOSED : SS_IDLE;
  }
  return SS_IDLE;  // a server opens none
}

/** Room for one more stream record; stream_add() cannot then fail, if
 *  known_reserve() has succeeded too. */
static GHTTP_Result streams_reserve(GHTTP_H2Conn * c) {
  if (c->nstreams < c->cap_streams) {
    return GHTTP_OK;
  }
  void * p = c->streams;
  GHTTP_Result r = ghttp_reserve(
      c->allocator, &p, &c->cap_streams, c->nstreams + 1, sizeof(Stream), 8);
  c->streams = p;
  return r;
}

static Stream * stream_add(GHTTP_H2Conn * c, uint32_t id) {
  known_add(c, id, (uint32_t)c->nstreams);
  Stream * s = &c->streams[c->nstreams++];
  memset(s, 0, sizeof(*s));
  s->id = id;
  s->mode = GHTTP_H2_STREAM_MESSAGE;
  s->recv_window = c->recv_initial;
  return s;
}

static int64_t stream_send_window(const GHTTP_H2Conn * c, const Stream * s) {
  return s->send_offset + (int64_t)c->peer.initial_window_size;
}

// Connection-level credit: window the peer may use again.
static GHTTP_Result credit_connection(GHTTP_H2Conn * c, uint64_t n) {
  c->recv_unreturned += n;
  uint64_t thr = c->limits.connection_window / 2;
  if (thr == 0) {
    thr = 1;
  }
  if (c->recv_unreturned >= thr && c->recv_unreturned > 0) {
    uint64_t inc = c->recv_unreturned;
    // Never beyond what the window can hold.
    if (inc > GHTTP_H2_MAX_WINDOW) {
      inc = GHTTP_H2_MAX_WINDOW;
    }
    GHTTP_Result r = ghttp_h2_write_window_update(c->out, 0, (uint32_t)inc);
    if (r != GHTTP_OK) {
      return oom(c);
    }
    c->recv_window += (int64_t)inc;
    c->recv_unreturned -= inc;
  }
  return GHTTP_OK;
}

static GHTTP_Result credit_stream(GHTTP_H2Conn * c, Stream * s, uint64_t n) {
  if (s->remote_ended) {
    return GHTTP_OK;  // the peer will send no more: no window to restore
  }
  s->recv_unreturned += n;
  uint64_t thr = c->recv_initial / 2;
  if (thr == 0) {
    thr = 1;
  }
  if (s->recv_unreturned >= thr) {
    uint64_t inc = s->recv_unreturned;
    if (inc > GHTTP_H2_MAX_WINDOW) {
      inc = GHTTP_H2_MAX_WINDOW;
    }
    GHTTP_Result r = ghttp_h2_write_window_update(c->out, s->id, (uint32_t)inc);
    if (r != GHTTP_OK) {
      return oom(c);
    }
    s->recv_window += (int64_t)inc;
    s->recv_unreturned -= inc;
  }
  return GHTTP_OK;
}

/**
 * Drop a stream from the table and remember how it ended. A stream refused
 * before it was in the table has only the second half of that, and its caller
 * has called known_reserve().
 */
static GHTTP_Result stream_remove(GHTTP_H2Conn * c, uint32_t id, ClosedHow how) {
  Known * k = known_find(c, id);
  if (!k) {
    closed_add(c, known_add(c, id, KNOWN_FORGOTTEN), how);
    return GHTTP_OK;
  }
  uint32_t place = k->ref;
  uint64_t held = c->streams[place].recv_conn_held;
  c->nstreams--;
  if (place != c->nstreams) {
    c->streams[place] = c->streams[c->nstreams];
    known_find(c, c->streams[place].id)->ref = place;
  }
  closed_add(c, k, how);
  // Data the application will never consume must not leak window.
  return held > 0 ? credit_connection(c, held) : GHTTP_OK;
}

static GHTTP_Result close_if_done(GHTTP_H2Conn * c, Stream * s) {
  if (s->local_ended && s->remote_ended) {
    return stream_remove(c, s->id, HOW_ENDED);
  }
  return GHTTP_OK;
}

/** One more thing the peer provoked, against the rapid-reset budget. */
static GHTTP_Result count_provoked(GHTTP_H2Conn * c) {
  if (++c->n_rst > c->limits.max_rst_per_interval) {
    return calm(c, "too many RST_STREAM frames");
  }
  return GHTTP_OK;
}

/** RST_STREAM, forget the stream, and report it; @p counted says whether the
 *  reset counts toward the rapid-reset budget. */
static GHTTP_Result reset_and_report(GHTTP_H2Conn * c, uint32_t id,
    uint32_t code, ClosedHow how, bool counted) {
  if (ghttp_h2_write_rst_stream(c->out, id, code) != GHTTP_OK) {
    return oom(c);
  }
  count_code(c->counts.resets_sent, code);
  GHTTP_Result r = stream_remove(c, id, how);
  if (r != GHTTP_OK) {
    return r;
  }
  c->ev.type = GHTTP_H2_EVENT_STREAM_ERROR;
  c->ev.stream_id = id;
  c->ev.error_code = code;
  // A reset provoked by the peer counts like one it sent (rapid reset).
  if (counted) {
    r = count_provoked(c);
    if (r != GHTTP_OK) {
      return r;
    }
  }
  // Uncounted or not, the replies are bounded by what the peer drains.
  return check_output(c);
}

/** A stream error: RST_STREAM, forget the stream, and report it. */
static GHTTP_Result stream_error(
    GHTTP_H2Conn * c, uint32_t id, uint32_t code, ClosedHow how) {
  return reset_and_report(c, id, code, how, true);
}

// ---------------------------------------------------------------------------
// The two places where push and priorities are decided, one function each, so
// that supporting either is a local change (RFC 9113 sections 5.3.2, 8.4).
// ---------------------------------------------------------------------------

/** Server push is disabled (ENABLE_PUSH = 0): a PUSH_PROMISE is an error. */
static GHTTP_Result h2_refuse_push(GHTTP_H2Conn * c) {
  return proto(c, "PUSH_PROMISE received but push is not enabled");
}

/** The RFC 7540 priority scheme is deprecated: PRIORITY is accepted and ignored. */
static GHTTP_Result h2_handle_priority(
    GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  (void)f;
  if (++c->n_priority > c->limits.max_priority_per_interval) {
    return calm(c, "too many PRIORITY frames");
  }
  return GHTTP_OK;
}

// ---------------------------------------------------------------------------
// Creation
// ---------------------------------------------------------------------------

static GHTTP_Result normalise_limits(GHTTP_H2Limits * dst, const GHTTP_H2Limits * src) {
  ghttp_h2_limits_default(dst);
  if (src) {
    if (src->size == 0) {
      return GHTTP_ERR_INVALID;  // not initialised with ghttp_h2_limits_default()
    }
    size_t n = src->size < sizeof(*dst) ? src->size : sizeof(*dst);
    memcpy(dst, src, n);
    dst->size = sizeof(*dst);
  }
  if (dst->max_frame_size < GHTTP_H2_DEFAULT_MAX_FRAME_SIZE
      || dst->max_frame_size > GHTTP_H2_MAX_MAX_FRAME_SIZE
      || dst->initial_window_size > GHTTP_H2_MAX_WINDOW
      || dst->connection_window < GHTTP_H2_DEFAULT_WINDOW
      || dst->connection_window > GHTTP_H2_MAX_WINDOW
      || dst->max_header_list_bytes > UINT32_MAX
      || dst->max_table_size > UINT32_MAX
      // A whole frame must fit in what may be buffered, and nothing that
      // bounds a header section or the streams can be zero.
      || dst->max_buffered_bytes < dst->max_frame_size + GHTTP_H2_FRAME_HEADER_SIZE
      || dst->max_header_list_bytes == 0 || dst->max_field_bytes == 0
      || dst->max_header_count == 0 || dst->max_header_block_bytes == 0
      || dst->max_body_bytes == 0 || dst->max_streams == 0
      || dst->max_concurrent_streams == 0 || dst->max_settings_per_interval == 0
      || dst->interval_ms == 0
      // Only a server sends SETTINGS_ENABLE_CONNECT_PROTOCOL (checked by the
      // caller, which knows the role); a flag is 0 or 1.
      || (dst->enable_connect_protocol != 0 && dst->enable_connect_protocol != 1)
      || dst->max_protocol_bytes == 0 || dst->max_cookie_fields == 0) {
    return GHTTP_ERR_INVALID;
  }
  return GHTTP_OK;
}

void ghttp_h2_conn_destroy(GHTTP_H2Conn * c) {
  if (!c) {
    return;
  }
  const GHTTP_Allocator * a = c->allocator;
  ghttp_buffer_destroy(c->in);
  ghttp_buffer_destroy(c->hb);
  ghttp_buffer_destroy(c->out);
  ghttp_buffer_destroy(c->enc_buf);
  ghttp_hpack_decoder_destroy(c->dec);
  ghttp_hpack_encoder_destroy(c->enc);
  ghttp_headers_destroy(c->list);
  ghttp_headers_destroy(c->send_list);
  ghttp_headers_destroy(c->trailers);
  ghttp_request_destroy(c->req);
  ghttp_response_destroy(c->resp);
  gcu_allocator_free(a, c->streams);
  gcu_allocator_free(a, c->known);
  gcu_allocator_free(a, c->unprocessed);
  gcu_allocator_free(a, c->closed);
  gcu_allocator_free(a, c);
}

GHTTP_Result ghttp_h2_conn_create(const GHTTP_Allocator * allocator,
    GHTTP_H2Role role, const GHTTP_H2Limits * limits, GHTTP_H2Conn ** out) {
  if (!out || (role != GHTTP_H2_CLIENT && role != GHTTP_H2_SERVER)) {
    return GHTTP_ERR_INVALID;
  }
  if (!allocator) {
    allocator = ghttp_allocator_default();
  }
  GHTTP_H2Conn * c = gcu_allocator_calloc(allocator, 1, sizeof(*c));
  if (!c) {
    return GHTTP_ERR_OOM;
  }
  c->allocator = allocator;
  c->role = role;
  GHTTP_Result r = normalise_limits(&c->limits, limits);
  if (r == GHTTP_OK && role == GHTTP_H2_CLIENT && c->limits.enable_connect_protocol) {
    r = GHTTP_ERR_INVALID;  // RFC 8441 section 3: only a server sends the setting
  }
  if (r != GHTTP_OK) {
    gcu_allocator_free(allocator, c);
    return r;
  }
  const GHTTP_H2Limits * l = &c->limits;

  GHTTP_HpackLimits hl;
  ghttp_hpack_limits_default(&hl);
  hl.max_table_size = l->max_table_size;
  hl.max_header_list_bytes = l->max_header_list_bytes;
  hl.max_field_bytes = l->max_field_bytes;
  hl.max_header_count = l->max_header_count;
  hl.max_cookie_fields = l->max_cookie_fields;
  GHTTP_HpackLimits el = hl;
  el.max_table_size = l->max_encoder_table_size;

  if (l->max_closed_streams > 0) {
    c->closed = gcu_allocator_calloc(
        allocator, l->max_closed_streams, sizeof(uint32_t));
    if (!c->closed) {
      r = GHTTP_ERR_OOM;
    }
  }
  if (r == GHTTP_OK) r = ghttp_buffer_create(allocator, &c->in);
  if (r == GHTTP_OK) r = ghttp_buffer_create(allocator, &c->hb);
  if (r == GHTTP_OK) r = ghttp_buffer_create(allocator, &c->out);
  if (r == GHTTP_OK) r = ghttp_buffer_create(allocator, &c->enc_buf);
  if (r == GHTTP_OK) {
    r = ghttp_hpack_decoder_create(
        allocator, &hl, GHTTP_HPACK_DEFAULT_TABLE_SIZE, &c->dec);
  }
  if (r == GHTTP_OK) {
    r = ghttp_hpack_encoder_create(
        allocator, &el, GHTTP_HPACK_DEFAULT_TABLE_SIZE, &c->enc);
  }
  if (r == GHTTP_OK) r = ghttp_headers_create(allocator, &c->list);
  if (r == GHTTP_OK) r = ghttp_headers_create(allocator, &c->send_list);
  if (r == GHTTP_OK) r = ghttp_headers_create(allocator, &c->trailers);
  if (r == GHTTP_OK) r = ghttp_request_create(allocator, &c->req);
  if (r == GHTTP_OK) r = ghttp_response_create(allocator, &c->resp);
  if (r != GHTTP_OK) {
    ghttp_h2_conn_destroy(c);
    return r;
  }

  ghttp_h2_settings_default(&c->peer);
  ghttp_h2_settings_default(&c->local);
  c->local.header_table_size = (uint32_t)l->max_table_size;
  c->local.enable_push = 0;
  c->local.max_concurrent_streams = l->max_concurrent_streams;
  c->local.initial_window_size = l->initial_window_size;
  c->local.max_frame_size = (uint32_t)l->max_frame_size;
  c->local.max_header_list_size = (uint32_t)l->max_header_list_bytes;
  c->local.enable_connect_protocol = l->enable_connect_protocol ? 1u : 0u;
  c->local.no_rfc7540_priorities = role == GHTTP_H2_SERVER ? 1u : 0u;

  c->next_local_id = 1;
  c->send_window = GHTTP_H2_DEFAULT_WINDOW;
  c->recv_window = l->connection_window;
  // Until the peer acknowledges our SETTINGS it may still use the default.
  c->recv_initial = l->initial_window_size > GHTTP_H2_DEFAULT_WINDOW
      ? l->initial_window_size : GHTTP_H2_DEFAULT_WINDOW;

  // The connection preface (section 3.4): the client's magic, then SETTINGS.
  if (role == GHTTP_H2_CLIENT) {
    r = ghttp_buffer_append(c->out, GHTTP_H2_PREFACE, GHTTP_H2_PREFACE_SIZE);
  }
  uint16_t ids[8];
  uint32_t vals[8];
  size_t n = 0;
  if (r == GHTTP_OK) {
    if (c->local.header_table_size != 4096) {
      ids[n] = GHTTP_H2_SETTINGS_HEADER_TABLE_SIZE;
      vals[n++] = c->local.header_table_size;
    }
    if (role == GHTTP_H2_CLIENT) {
      ids[n] = GHTTP_H2_SETTINGS_ENABLE_PUSH;
      vals[n++] = 0;
    }
    ids[n] = GHTTP_H2_SETTINGS_MAX_CONCURRENT_STREAMS;
    vals[n++] = c->local.max_concurrent_streams;
    if (c->local.initial_window_size != GHTTP_H2_DEFAULT_WINDOW) {
      ids[n] = GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE;
      vals[n++] = c->local.initial_window_size;
    }
    if (c->local.max_frame_size != GHTTP_H2_DEFAULT_MAX_FRAME_SIZE) {
      ids[n] = GHTTP_H2_SETTINGS_MAX_FRAME_SIZE;
      vals[n++] = c->local.max_frame_size;
    }
    ids[n] = GHTTP_H2_SETTINGS_MAX_HEADER_LIST_SIZE;
    vals[n++] = c->local.max_header_list_size;
    if (c->local.enable_connect_protocol) {
      ids[n] = GHTTP_H2_SETTINGS_ENABLE_CONNECT_PROTOCOL;
      vals[n++] = 1;
    }
    if (c->local.no_rfc7540_priorities) {
      ids[n] = GHTTP_H2_SETTINGS_NO_RFC7540_PRIORITIES;
      vals[n++] = 1;
    }
    r = ghttp_h2_write_settings(c->out, ids, vals, n, 0);
  }
  if (r == GHTTP_OK && l->connection_window > GHTTP_H2_DEFAULT_WINDOW) {
    r = ghttp_h2_write_window_update(
        c->out, 0, l->connection_window - GHTTP_H2_DEFAULT_WINDOW);
  }
  if (r != GHTTP_OK) {
    ghttp_h2_conn_destroy(c);
    return r == GHTTP_ERR_INVALID ? GHTTP_ERR_INTERNAL : r;
  }
  *out = c;
  return GHTTP_OK;
}

// ---------------------------------------------------------------------------
// Receiving: frame handlers. Each returns GHTTP_OK (possibly with c->ev set)
// or the connection error it has already recorded.
// ---------------------------------------------------------------------------

static GHTTP_Result complete_block(GHTTP_H2Conn * c);

static GHTTP_Result on_data(GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  uint32_t id = f->header.stream_id;
  uint64_t len = f->header.length;

  // Section 6.9: every flow-controlled frame counts against the connection
  // window, whatever becomes of it.
  if ((int64_t)len > c->recv_window) {
    return conn_fail(c, GHTTP_H2_FLOW_CONTROL_ERROR,
        "DATA exceeds the connection window", GHTTP_ERR_CORRUPT);
  }
  c->recv_window -= (int64_t)len;

  Stream * s = NULL;
  switch (classify(c, id, &s)) {
    case SS_IDLE:
      return proto(c, "DATA on an idle stream");
    case SS_CLOSED: {
      ClosedHow how;
      bool remembered = closed_find(c, id, &how);
      if (remembered && how == HOW_SENT_RST) {
        // Sent before the peer saw our RST_STREAM: minimal processing.
        return credit_connection(c, len);
      }
      if (!remembered && closed_forgotten(c, id)) {
        return credit_connection(c, len);  // closed so long ago it is not remembered
      }
      if (!remembered) {
        return proto(c, "DATA on a stream that is not known to have been open");
      }
      return conn_fail(c, GHTTP_H2_STREAM_CLOSED, "DATA on a closed stream",
          GHTTP_ERR_CORRUPT);
    }
    case SS_ACTIVE:
      break;
  }

  if (s->remote_ended) {
    GHTTP_Result r = credit_connection(c, len);
    return r != GHTTP_OK ? r
        : stream_error(c, id, GHTTP_H2_STREAM_CLOSED, HOW_SENT_RST);
  }
  if (c->role == GHTTP_H2_CLIENT && !s->got_headers) {
    GHTTP_Result r = credit_connection(c, len);
    return r != GHTTP_OK ? r
        : stream_error(c, id, GHTTP_H2_PROTOCOL_ERROR, HOW_SENT_RST);
  }
  if ((int64_t)len > s->recv_window) {
    GHTTP_Result r = credit_connection(c, len);
    return r != GHTTP_OK ? r
        : stream_error(c, id, GHTTP_H2_FLOW_CONTROL_ERROR, HOW_SENT_RST);
  }
  if (s->no_content && f->data_len > 0) {
    // RFC 9110 section 6.4.1: this response has no content, so DATA is malformed.
    GHTTP_Result r = credit_connection(c, len);
    return r != GHTTP_OK ? r
        : stream_error(c, id, GHTTP_H2_PROTOCOL_ERROR, HOW_SENT_RST);
  }
  s->recv_window -= (int64_t)len;

  size_t dlen = f->data_len;
  s->received += dlen;
  if (s->mode == GHTTP_H2_STREAM_MESSAGE) {
    bool bad = false;
    if (s->has_length) {
      bad = s->received > s->length
          || (f->end_stream && s->received != s->length);
    }
    if (bad) {
      GHTTP_Result r = credit_connection(c, len);
      return r != GHTTP_OK ? r
          : stream_error(c, id, GHTTP_H2_PROTOCOL_ERROR, HOW_SENT_RST);
    }
    if (s->received > c->limits.max_body_bytes) {
      GHTTP_Result r = credit_connection(c, len);
      return r != GHTTP_OK ? r
          : stream_error(c, id, GHTTP_H2_ENHANCE_YOUR_CALM, HOW_SENT_RST);
    }
  }

  // Padding is never seen by the application, so its credit goes back now.
  uint64_t pad = len - dlen;
  if (f->end_stream) {
    s->remote_ended = true;
  }
  GHTTP_Result r = GHTTP_OK;
  if (pad > 0) {
    r = credit_connection(c, pad);
    if (r == GHTTP_OK) {
      r = credit_stream(c, s, pad);
    }
  }
  if (r == GHTTP_OK) {
    if (c->limits.manual_flow_control) {
      s->recv_conn_held += dlen;
      s->recv_stream_held += dlen;
    } else if (dlen > 0) {
      r = credit_connection(c, dlen);
      if (r == GHTTP_OK) {
        r = credit_stream(c, s, dlen);
      }
    }
  }
  if (r != GHTTP_OK) {
    return r;
  }
  c->ev.type = GHTTP_H2_EVENT_DATA;
  c->ev.stream_id = id;
  c->ev.end_stream = f->end_stream;
  c->ev.data = f->data;
  c->ev.data_len = dlen;
  r = close_if_done(c, s);
  return r != GHTTP_OK ? r : check_output(c);
}

static GHTTP_Result start_block(GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  uint32_t id = f->header.stream_id;
  Stream * s = NULL;
  BlockKind kind;
  switch (classify(c, id, &s)) {
    case SS_IDLE:
      if (c->role == GHTTP_H2_CLIENT || !peer_initiated(c, id)) {
        return proto(c, "HEADERS on a stream the sender may not open");
      }
      c->highest_peer_id = id;  // opening it closes every lower idle stream
      kind = KIND_NEW;
      break;
    case SS_CLOSED: {
      ClosedHow how;
      bool remembered = closed_find(c, id, &how);
      if (remembered && how == HOW_SENT_RST) {
        kind = KIND_DISCARD;  // compression state still has to be updated
        break;
      }
      if (!remembered && closed_forgotten(c, id)) {
        kind = KIND_DISCARD;  // closed so long ago it is not remembered
        break;
      }
      if (!remembered) {
        // Lower than a stream already opened and never seen open: section
        // 5.1.1, an unexpected stream identifier.
        return proto(c, "unexpected stream identifier");
      }
      return conn_fail(c, GHTTP_H2_STREAM_CLOSED, "HEADERS on a closed stream",
          GHTTP_ERR_CORRUPT);
    }
    default:
      kind = KIND_EXISTING;
      break;
  }
  // The priority fields of a HEADERS frame are parsed and ignored.
  ghttp_buffer_clear(c->hb);
  c->hb_active = true;
  c->hb_kind = kind;
  c->hb_stream = id;
  c->hb_end_stream = f->end_stream;
  c->hb_frames = 1;
  c->hb_wire = GHTTP_H2_FRAME_HEADER_SIZE + (uint64_t)f->header.length;
  return GHTTP_OK;
}

static GHTTP_Result add_fragment(GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  if (f->data_len > c->limits.max_header_block_bytes
      || ghttp_buffer_size(c->hb) > c->limits.max_header_block_bytes - f->data_len) {
    return calm(c, "header block too large");
  }
  if (ghttp_buffer_append(c->hb, f->data, f->data_len) != GHTTP_OK) {
    return oom(c);
  }
  return GHTTP_OK;
}

static GHTTP_Result on_headers(GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  GHTTP_Result r = start_block(c, f);
  if (r != GHTTP_OK) {
    return r;
  }
  r = add_fragment(c, f);
  if (r != GHTTP_OK) {
    return r;
  }
  return f->end_headers ? complete_block(c) : GHTTP_OK;
}

static GHTTP_Result on_continuation(GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  if (!c->hb_active) {
    return proto(c, "CONTINUATION without a header block to continue");
  }
  if (++c->hb_frames - 1 > c->limits.max_continuation_frames) {
    return calm(c, "too many CONTINUATION frames");
  }
  GHTTP_Result r = add_fragment(c, f);
  if (r != GHTTP_OK) {
    return r;
  }
  c->hb_wire += GHTTP_H2_FRAME_HEADER_SIZE + (uint64_t)f->header.length;
  return f->end_headers ? complete_block(c) : GHTTP_OK;
}

/** A stream error caused by a malformed message. */
static GHTTP_Result malformed(GHTTP_H2Conn * c, uint32_t id) {
  return stream_error(c, id, GHTTP_H2_PROTOCOL_ERROR, HOW_SENT_RST);
}

static GHTTP_Result read_trailers_for(GHTTP_H2Conn * c, Stream * s) {
  uint32_t id = s->id;
  if (s->mode == GHTTP_H2_STREAM_TUNNEL || !c->hb_end_stream) {
    return malformed(c, id);  // section 8.1: trailers end the stream
  }
  GHTTP_Result r = ghttp_h2msg_read_trailers(c->allocator, c->list, c->trailers);
  if (r == GHTTP_ERR_OOM) {
    return oom(c);
  }
  if (r != GHTTP_OK || (s->has_length && s->received != s->length)) {
    return malformed(c, id);
  }
  s->remote_ended = true;
  c->ev.type = GHTTP_H2_EVENT_TRAILERS;
  c->ev.stream_id = id;
  c->ev.end_stream = 1;
  return close_if_done(c, s);
}

static GHTTP_Result complete_block(GHTTP_H2Conn * c) {
  c->hb_active = false;
  uint32_t id = c->hb_stream;
  ghttp_headers_clear(c->list);
  GHTTP_Result r = ghttp_hpack_decode(
      c->dec, ghttp_buffer_data(c->hb), ghttp_buffer_size(c->hb), c->list);
  ghttp_buffer_clear(c->hb);
  // Over the header list or the field count, the block was decoded whole and
  // the table is in step: the stream is lost, not the connection (RFC 9113
  // section 10.5.1).
  bool over = r == GHTTP_ERR_LIMIT
      && ghttp_hpack_decoder_excess(c->dec) != GHTTP_HPACK_EXCESS_NONE;
  if (over) {
    r = GHTTP_OK;
  }
  if (r == GHTTP_ERR_CORRUPT) {
    return conn_fail(c, GHTTP_H2_COMPRESSION_ERROR,
        "header block could not be decoded", GHTTP_ERR_CORRUPT);
  }
  if (r == GHTTP_ERR_LIMIT) {
    return calm(c, "header field too large");
  }
  if (r != GHTTP_OK) {
    return r == GHTTP_ERR_OOM ? oom(c)
        : conn_fail(c, GHTTP_H2_INTERNAL_ERROR, "internal error", r);
  }

  if (c->hb_kind == KIND_DISCARD) {
    // There is no stream to reset; an oversize block still counts, or a stream
    // already closed would be a way to send them without bound.
    return over ? count_provoked(c) : GHTTP_OK;
  }

  if (c->hb_kind == KIND_NEW) {
    // A request opens a stream (a server). Its id is remembered whether or not
    // the stream is accepted.
    if (known_reserve(c) != GHTTP_OK) {
      return oom(c);
    }
    if (c->goaway_sent && id > c->goaway_sent_last) {
      // Section 6.8: a stream above the last id of our GOAWAY may be
      // discarded; it is still answered with REFUSED_STREAM, so that the
      // client knows to retry it elsewhere, but the client did not provoke it
      // by resetting anything, so it does not count toward the rapid-reset
      // budget. A client still opening streams it was told would be refused
      // is bounded by the output limit, not ended for it. An oversize block
      // is counted here as everywhere.
      return reset_and_report(
          c, id, GHTTP_H2_REFUSED_STREAM, HOW_SENT_RST, over);
    }
    if (c->nstreams >= c->limits.max_concurrent_streams
        || c->nstreams >= c->limits.max_streams) {
      return stream_error(c, id, GHTTP_H2_REFUSED_STREAM, HOW_SENT_RST);
    }
    if (over) {
      // Section 10.5.1 lets the server answer 431, and RFC 9110 section 5.4
      // asks for an answer: the stream is opened with nothing of the request
      // kept, and the caller answers it.
      // Whatever an earlier request left in the object is withheld, so that
      // nothing of another stream's is read.
      c->req_withheld = true;
      if (streams_reserve(c) != GHTTP_OK) {
        return oom(c);
      }
      Stream * s = stream_add(c, id);
      c->last_peer_id = id;
      s->got_headers = true;
      s->mode = GHTTP_H2_STREAM_MESSAGE;
      s->remote_ended = c->hb_end_stream;
      c->ev.type = GHTTP_H2_EVENT_HEADERS;
      c->ev.stream_id = id;
      c->ev.end_stream = c->hb_end_stream;
      c->ev.header_list_too_large = 1;
      return GHTTP_OK;
    }
    c->req_withheld = false;
    GHTTP_H2MsgInfo info;
    // A :protocol is allowed when this server has said so in its SETTINGS
    // (RFC 8441 section 4); the client may use it as soon as it has read them.
    r = ghttp_h2msg_read_request(c->allocator, c->list, c->req, &info,
        c->local.enable_connect_protocol != 0, c->limits.max_protocol_bytes);
    if (r == GHTTP_ERR_OOM) {
      return oom(c);
    }
    if (r == GHTTP_ERR_LIMIT) {
      return stream_error(c, id, GHTTP_H2_ENHANCE_YOUR_CALM, HOW_SENT_RST);
    }
    if (r != GHTTP_OK
        || (c->hb_end_stream && info.has_length && info.length != 0
            && !info.connect)) {
      return malformed(c, id);
    }
    if (streams_reserve(c) != GHTTP_OK) {
      return oom(c);
    }
    Stream * s = stream_add(c, id);
    c->last_peer_id = id;  // accepted: the GOAWAY id may now name it
    s->got_headers = true;
    s->connect = info.connect;
    s->mode = info.connect ? GHTTP_H2_STREAM_TUNNEL : GHTTP_H2_STREAM_MESSAGE;
    s->has_length = info.has_length && !info.connect;
    s->length = info.length;
    s->remote_ended = c->hb_end_stream;
    c->ev.type = GHTTP_H2_EVENT_HEADERS;
    c->ev.stream_id = id;
    c->ev.end_stream = c->hb_end_stream;
    c->ev.scheme = info.scheme;
    c->ev.authority = info.authority;
    c->ev.protocol = info.protocol;
    c->ev.tunnel = info.connect;
    return GHTTP_OK;
  }

  Stream * s = stream_find(c, id);
  if (!s) {
    // It closed while the block was arriving: the peer had ended the stream
    // before it began the block, and the application has ended it since. (A
    // reset by the application makes the block KIND_DISCARD instead.) So the
    // block is for a closed stream, as in start_block() (section 5.1).
    return conn_fail(c, GHTTP_H2_STREAM_CLOSED, "HEADERS on a closed stream",
        GHTTP_ERR_CORRUPT);
  }
  if (s->remote_ended) {
    return stream_error(c, id, GHTTP_H2_STREAM_CLOSED, HOW_SENT_RST);
  }
  if (over) {
    return stream_error(c, id, GHTTP_H2_ENHANCE_YOUR_CALM, HOW_SENT_RST);
  }
  if (c->role == GHTTP_H2_SERVER || s->got_headers) {
    return read_trailers_for(c, s);
  }

  // A client reads a response.
  GHTTP_H2MsgInfo info;
  r = ghttp_h2msg_read_response(c->allocator, c->list, c->resp, &info);
  if (r == GHTTP_ERR_OOM) {
    return oom(c);
  }
  if (r != GHTTP_OK) {
    return malformed(c, id);
  }
  if (info.status < 200) {
    if (c->hb_end_stream) {
      return malformed(c, id);  // section 8.1: an interim response ends nothing
    }
    c->ev.type = GHTTP_H2_EVENT_HEADERS;
    c->ev.stream_id = id;
    c->ev.interim = 1;
    return GHTTP_OK;
  }
  bool no_content = s->is_head || ghttp_h2msg_status_has_no_content(info.status);
  if (c->hb_end_stream && info.has_length && info.length != 0 && !no_content) {
    return malformed(c, id);
  }
  s->got_headers = true;
  s->no_content = no_content;
  s->has_length = info.has_length && !no_content;
  s->length = info.length;
  if (s->connect && info.status >= 200 && info.status < 300) {
    s->mode = GHTTP_H2_STREAM_TUNNEL;
    s->has_length = false;
    c->ev.tunnel = 1;
  }
  s->remote_ended = c->hb_end_stream;
  c->ev.type = GHTTP_H2_EVENT_HEADERS;
  c->ev.stream_id = id;
  c->ev.end_stream = c->hb_end_stream;
  return close_if_done(c, s);
}

static GHTTP_Result on_rst(GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  uint32_t id = f->header.stream_id;
  Stream * s = NULL;
  switch (classify(c, id, &s)) {
    case SS_IDLE:
      return proto(c, "RST_STREAM on an idle stream");
    case SS_CLOSED:
      return GHTTP_OK;  // allowed for a while after the stream ends
    case SS_ACTIVE:
      break;
  }
  count_code(c->counts.resets_received, f->error_code);
  GHTTP_Result r = stream_remove(c, id, HOW_RECV_RST);
  if (r != GHTTP_OK) {
    return r;
  }
  c->ev.type = GHTTP_H2_EVENT_STREAM_RESET;
  c->ev.stream_id = id;
  c->ev.error_code = f->error_code;
  return GHTTP_OK;
}

static GHTTP_Result on_window_update(GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  uint32_t id = f->header.stream_id;
  if (id == 0) {
    if ((int64_t)f->increment > (int64_t)GHTTP_H2_MAX_WINDOW - c->send_window) {
      return conn_fail(c, GHTTP_H2_FLOW_CONTROL_ERROR,
          "WINDOW_UPDATE overflows the connection window", GHTTP_ERR_CORRUPT);
    }
    c->send_window += f->increment;
  } else {
    Stream * s = NULL;
    switch (classify(c, id, &s)) {
      case SS_IDLE:
        return proto(c, "WINDOW_UPDATE on an idle stream");
      case SS_CLOSED:
        // No effect; but a flood of them is still work for us.
        if (++c->n_ignored_wu > c->limits.max_ignored_window_updates_per_interval) {
          return calm(c, "too many WINDOW_UPDATE frames for closed streams");
        }
        return GHTTP_OK;
      case SS_ACTIVE:
        break;
    }
    if ((int64_t)f->increment > (int64_t)GHTTP_H2_MAX_WINDOW - stream_send_window(c, s)) {
      return stream_error(c, id, GHTTP_H2_FLOW_CONTROL_ERROR, HOW_SENT_RST);
    }
    s->send_offset += f->increment;
  }
  c->ev.type = GHTTP_H2_EVENT_WINDOW_UPDATE;
  c->ev.stream_id = id;
  c->ev.increment = f->increment;
  return GHTTP_OK;
}

static void call_extension_setting(
    GHTTP_H2Conn * c, uint16_t id, uint32_t value) {
  if (c->ext_fn) {
    GHTTP_H2Extension x;
    memset(&x, 0, sizeof(x));
    x.size = sizeof(x);
    x.kind = GHTTP_H2_EXT_SETTING;
    x.setting_id = id;
    x.setting_value = value;
    c->ext_fn(c->ext_ctx, &x);
  }
}

/**
 * The largest send_offset of the open streams. One SETTINGS frame can name
 * SETTINGS_INITIAL_WINDOW_SIZE thousands of times, and nothing in it changes
 * an offset, so the streams are read once for the frame.
 */
static int64_t send_offset_top(GHTTP_H2Conn * c) {
  if (!c->send_top_known) {
    int64_t top = INT64_MIN;
    for (size_t i = 0; i < c->nstreams; i++) {
      if (c->streams[i].send_offset > top) {
        top = c->streams[i].send_offset;
      }
    }
    c->send_top = top;
    c->send_top_known = true;
  }
  return c->send_top;
}

static GHTTP_Result apply_peer_setting(
    GHTTP_H2Conn * c, uint16_t id, uint32_t v) {
  switch (id) {
    case GHTTP_H2_SETTINGS_HEADER_TABLE_SIZE: {
      c->peer.header_table_size = v;
      size_t use = v;
      if (use > c->limits.max_encoder_table_size) {
        use = c->limits.max_encoder_table_size;
      }
      if (ghttp_hpack_encoder_set_peer_table_size(c->enc, use) != GHTTP_OK) {
        return oom(c);
      }
      break;
    }
    case GHTTP_H2_SETTINGS_ENABLE_PUSH:
      if (v > 1) {
        return proto(c, "SETTINGS_ENABLE_PUSH is neither 0 nor 1");
      }
      if (v == 1 && c->role == GHTTP_H2_CLIENT) {
        return proto(c, "a server set SETTINGS_ENABLE_PUSH to 1");
      }
      c->peer.enable_push = v;
      break;
    case GHTTP_H2_SETTINGS_MAX_CONCURRENT_STREAMS:
      c->peer.max_concurrent_streams = v;
      break;
    case GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE: {
      if (v > GHTTP_H2_MAX_WINDOW) {
        return conn_fail(c, GHTTP_H2_FLOW_CONTROL_ERROR,
            "SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1", GHTTP_ERR_CORRUPT);
      }
      // Only a larger value can take a window past the maximum.
      if (v > c->peer.initial_window_size && c->nstreams > 0
          && send_offset_top(c) + (int64_t)v > (int64_t)GHTTP_H2_MAX_WINDOW) {
        return conn_fail(c, GHTTP_H2_FLOW_CONTROL_ERROR,
            "SETTINGS_INITIAL_WINDOW_SIZE overflows a stream window",
            GHTTP_ERR_CORRUPT);
      }
      c->peer.initial_window_size = v;
      break;
    }
    case GHTTP_H2_SETTINGS_MAX_FRAME_SIZE:
      if (v < GHTTP_H2_DEFAULT_MAX_FRAME_SIZE || v > GHTTP_H2_MAX_MAX_FRAME_SIZE) {
        return proto(c, "SETTINGS_MAX_FRAME_SIZE out of range");
      }
      c->peer.max_frame_size = v;
      break;
    case GHTTP_H2_SETTINGS_MAX_HEADER_LIST_SIZE:
      c->peer.max_header_list_size = v;
      break;
    case GHTTP_H2_SETTINGS_NO_RFC7540_PRIORITIES:
      // RFC 9218 section 2.1. A change after the first frame MAY be treated
      // as an error; nothing here depends on the value, so it is not.
      if (v > 1) {
        return proto(c, "SETTINGS_NO_RFC7540_PRIORITIES is neither 0 nor 1");
      }
      c->peer.no_rfc7540_priorities = v;
      break;
    case GHTTP_H2_SETTINGS_ENABLE_CONNECT_PROTOCOL:
      // RFC 8441 section 3.
      if (v > 1) {
        return proto(c, "SETTINGS_ENABLE_CONNECT_PROTOCOL is neither 0 nor 1");
      }
      if (c->role == GHTTP_H2_SERVER) {
        // Only a server's setting. A client's 1 claims what it cannot offer;
        // its 0 is what some libraries (Python h2) put in every first SETTINGS,
        // says nothing, and is ignored.
        if (v == 1) {
          return proto(c, "a client sent SETTINGS_ENABLE_CONNECT_PROTOCOL = 1");
        }
        break;
      }
      if (v == 0 && c->peer.enable_connect_protocol == 1) {
        return proto(c, "SETTINGS_ENABLE_CONNECT_PROTOCOL changed from 1 to 0");
      }
      c->peer.enable_connect_protocol = v;
      break;
    default:
      call_extension_setting(c, id, v);  // section 5.5: otherwise ignored
      break;
  }
  return GHTTP_OK;
}

static GHTTP_Result on_settings(GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  c->settings_done = true;  // the first one, which ends the preface, is in
  if (++c->n_settings > c->limits.max_settings_per_interval) {
    return calm(c, "too many SETTINGS frames");
  }
  if (f->ack) {
    if (!c->local_acked) {
      // Our SETTINGS take effect now (section 6.5.3).
      c->local_acked = true;
      int64_t delta = (int64_t)c->local.initial_window_size - (int64_t)c->recv_initial;
      for (size_t i = 0; i < c->nstreams; i++) {
        c->streams[i].recv_window += delta;
      }
      c->recv_initial = c->local.initial_window_size;
      if (ghttp_hpack_decoder_set_max_table_size(
              c->dec, c->local.header_table_size) != GHTTP_OK) {
        // The decoder was made with this limit, so it does not refuse it.
        return conn_fail(c, GHTTP_H2_INTERNAL_ERROR,
            "the header table's size was refused", GHTTP_ERR_INTERNAL);
      }
      c->ev.type = GHTTP_H2_EVENT_SETTINGS_ACK;
    }
    return GHTTP_OK;  // an ACK with nothing to acknowledge is ignored
  }
  c->send_top_known = false;
  for (size_t i = 0; i < f->settings_count; i++) {
    uint16_t id;
    uint32_t v;
    ghttp_h2_frame_setting_at(f, i, &id, &v);
    GHTTP_Result r = apply_peer_setting(c, id, v);
    if (r != GHTTP_OK) {
      return r;
    }
  }
  if (ghttp_h2_write_settings(c->out, NULL, NULL, 0, 1) != GHTTP_OK) {
    return oom(c);
  }
  c->ev.type = GHTTP_H2_EVENT_SETTINGS;
  return check_output(c);
}

static GHTTP_Result on_ping(GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  if (++c->n_ping > c->limits.max_ping_per_interval) {
    return calm(c, "too many PING frames");
  }
  if (f->ack) {
    c->ev.type = GHTTP_H2_EVENT_PING_ACK;
  } else {
    if (ghttp_h2_write_ping(c->out, f->ping, 1) != GHTTP_OK) {
      return oom(c);
    }
    c->ev.type = GHTTP_H2_EVENT_PING;
  }
  c->ev.data_len = 8;
  return check_output(c);
}

static GHTTP_Result on_goaway(GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  if (c->goaway_received && f->last_stream_id > c->goaway_received_last) {
    return proto(c, "GOAWAY last stream id increased");  // section 6.8
  }
  count_code(c->counts.goaways_received, f->error_code);
  // An earlier GOAWAY already closed every stream above its own last one, and
  // no stream is opened after one.
  size_t end = c->goaway_received
      ? known_index(c, c->goaway_received_last + 1u) : c->n_known;
  c->goaway_received = true;
  c->goaway_received_last = f->last_stream_id;
  // Streams this endpoint opened beyond the last one processed will not be
  // answered (section 6.8): close them and report each one, in the calls that
  // follow, as GHTTP_H2_EVENT_STREAM_UNPROCESSED so the request can be retried.
  if (c->role == GHTTP_H2_CLIENT) {
    // The list is empty here: no input is read until it has been reported.
    for (size_t i = known_index(c, f->last_stream_id + 1u); i < end; i++) {
      if (c->known[i].ref >= KNOWN_CLOSED) {
        continue;
      }
      uint32_t id = c->known[i].id;
      if (c->n_unprocessed == c->cap_unprocessed) {
        void * q = c->unprocessed;
        if (ghttp_reserve(c->allocator, &q, &c->cap_unprocessed,
                c->n_unprocessed + 1, sizeof(uint32_t), 8) != GHTTP_OK) {
          return oom(c);
        }
        c->unprocessed = q;
      }
      c->unprocessed[c->n_unprocessed++] = id;
      GHTTP_Result r = stream_remove(c, id, HOW_RECV_RST);
      if (r != GHTTP_OK) {
        return r;
      }
    }
  }
  c->ev.type = GHTTP_H2_EVENT_GOAWAY;
  c->ev.error_code = f->error_code;
  c->ev.last_stream_id = f->last_stream_id;
  c->ev.data = f->data;
  c->ev.data_len = f->data_len;
  return GHTTP_OK;
}

/**
 * PRIORITY_UPDATE (RFC 9218 section 7.1): what makes one a connection error.
 * The priority it carries is not acted on; a frame that breaks no rule is then
 * treated as any frame of a type this connection does not know.
 */
static GHTTP_Result check_priority_update(
    GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  if (c->role == GHTTP_H2_CLIENT) {
    return proto(c, "a server sent PRIORITY_UPDATE");
  }
  if (f->header.stream_id != 0) {
    return proto(c, "PRIORITY_UPDATE on a stream");
  }
  if (f->data_len < 4) {
    return conn_fail(c, GHTTP_H2_FRAME_SIZE_ERROR,
        "PRIORITY_UPDATE too short to name a stream", GHTTP_ERR_CORRUPT);
  }
  uint32_t id = (((uint32_t)f->data[0] << 24) | ((uint32_t)f->data[1] << 16)
      | ((uint32_t)f->data[2] << 8) | (uint32_t)f->data[3]) & 0x7fffffffu;
  if (id == 0) {
    return proto(c, "PRIORITY_UPDATE names stream 0");
  }
  if ((id & 1u) == 0) {
    // An even identifier is a push stream, and none has ever been promised.
    return proto(c, "PRIORITY_UPDATE names an idle push stream");
  }
  return GHTTP_OK;
}

static GHTTP_Result on_unknown(GHTTP_H2Conn * c, const GHTTP_H2Frame * f) {
  if (++c->n_extension > c->limits.max_extension_per_interval) {
    return calm(c, "too many frames of unknown types");
  }
  if (c->ext_fn) {
    GHTTP_H2Extension x;
    memset(&x, 0, sizeof(x));
    x.size = sizeof(x);
    x.kind = GHTTP_H2_EXT_FRAME;
    x.frame = f->header;
    x.payload = f->data;
    x.payload_len = f->data_len;
    c->ext_fn(c->ext_ctx, &x);
  }
  return GHTTP_OK;
}

/** A stream error the frame header already showed (a PRIORITY of the wrong size). */
static GHTTP_Result on_header_stream_error(GHTTP_H2Conn * c) {
  uint32_t id = c->hdr_err.stream_id;
  Stream * s = NULL;
  switch (classify(c, id, &s)) {
    case SS_IDLE:
      return conn_fail(c, c->hdr_err.code, "frame size error on an idle stream",
          GHTTP_ERR_CORRUPT);
    case SS_CLOSED:
      return GHTTP_OK;
    case SS_ACTIVE:
      break;
  }
  return stream_error(c, id, c->hdr_err.code, HOW_SENT_RST);
}

/** process_frame(), with @p f for the frame it reads. */
static GHTTP_Result process_frame_through(GHTTP_H2Conn * c, GHTTP_H2Frame * f) {
  const uint8_t * payload = (const uint8_t *)ghttp_buffer_data(c->in)
      + GHTTP_H2_FRAME_HEADER_SIZE;
  if (c->hdr_stream_error) {
    return on_header_stream_error(c);
  }
  GHTTP_H2FrameError err;
  GHTTP_Result r = ghttp_h2_frame_parse(
      &c->hdr, payload, c->limits.max_frame_size, f, &err);
  if (r != GHTTP_OK) {
    if (err.connection) {
      return conn_fail(c, err.code, "malformed frame", GHTTP_ERR_CORRUPT);
    }
    // A zero WINDOW_UPDATE increment: a stream error, unless idle.
    c->hdr_err = err;
    return on_header_stream_error(c);
  }

  // Only progress (HEADERS, or DATA with data or END_STREAM) ends a run of
  // empty DATA frames: interleaving PINGs or WINDOW_UPDATEs does not.
  bool empty_data = f->header.type == GHTTP_H2_DATA && f->data_len == 0
      && !f->end_stream;
  if (empty_data) {
    if (++c->n_empty_data > c->limits.max_empty_data_frames) {
      return calm(c, "too many empty DATA frames");
    }
  } else if (f->header.type == GHTTP_H2_HEADERS
      || (f->header.type == GHTTP_H2_DATA && (f->data_len > 0 || f->end_stream))) {
    c->n_empty_data = 0;  // progress; any other frame leaves the count where it was
  }

  switch (f->header.type) {
    case GHTTP_H2_DATA:
      return on_data(c, f);
    case GHTTP_H2_HEADERS:
      return on_headers(c, f);
    case GHTTP_H2_PRIORITY:
      return h2_handle_priority(c, f);
    case GHTTP_H2_RST_STREAM: {
      GHTTP_Result counted = count_provoked(c);
      return counted != GHTTP_OK ? counted : on_rst(c, f);
    }
    case GHTTP_H2_SETTINGS:
      return on_settings(c, f);
    case GHTTP_H2_PUSH_PROMISE:
      return h2_refuse_push(c);
    case GHTTP_H2_PING:
      return on_ping(c, f);
    case GHTTP_H2_GOAWAY:
      return on_goaway(c, f);
    case GHTTP_H2_WINDOW_UPDATE:
      return on_window_update(c, f);
    case GHTTP_H2_CONTINUATION:
      return on_continuation(c, f);
    default:
      if (f->header.type == GHTTP_H2_PRIORITY_UPDATE) {
        GHTTP_Result checked = check_priority_update(c, f);
        if (checked != GHTTP_OK) {
          return checked;
        }
      }
      return on_unknown(c, f);
  }
}

static GHTTP_Result process_frame(GHTTP_H2Conn * c) {
  // A PING's octets are the only ones a parsed frame has a copy of; the rest
  // it points to, in the input.
  GHTTP_H2Frame f;
  GHTTP_Result r = process_frame_through(c, &f);
  if (c->hdr.type == GHTTP_H2_PING) {
    (void)gsec_wipe(f.ping, sizeof(f.ping));
  }
  return r;
}

// ---------------------------------------------------------------------------
// Feeding
// ---------------------------------------------------------------------------

static GHTTP_Result take_header(GHTTP_H2Conn * c, const uint8_t * data,
    size_t len, size_t * used, bool * ready) {
  size_t have = ghttp_buffer_size(c->in);
  size_t take = GHTTP_H2_FRAME_HEADER_SIZE - have;
  if (take > len - *used) {
    take = len - *used;
  }
  if (ghttp_buffer_append(c->in, data + *used, take) != GHTTP_OK) {
    return oom(c);
  }
  *used += take;
  if (ghttp_buffer_size(c->in) < GHTTP_H2_FRAME_HEADER_SIZE) {
    *ready = false;
    return GHTTP_OK;
  }
  ghttp_h2_frame_header_parse(
      (const uint8_t *)ghttp_buffer_data(c->in), &c->hdr);

  // What the header alone shows to be wrong.
  GHTTP_H2FrameError err;
  c->hdr_stream_error = false;
  if (ghttp_h2_frame_header_check(&c->hdr, c->limits.max_frame_size, &err)
      != GHTTP_OK) {
    if (err.connection) {
      return conn_fail(c, err.code, "malformed frame header", GHTTP_ERR_CORRUPT);
    }
    c->hdr_stream_error = true;
    c->hdr_err = err;
  }
  // The first frame from the peer is its SETTINGS (section 3.4).
  if (!c->settings_received) {
    if (c->hdr.type != GHTTP_H2_SETTINGS
        || (c->hdr.flags & GHTTP_H2_FLAG_ACK)) {
      return proto(c, "the connection preface did not end with SETTINGS");
    }
    c->settings_received = true;
  }
  // A header block admits nothing but its CONTINUATIONs (section 6.10).
  if (c->hb_active
      && (c->hdr.type != GHTTP_H2_CONTINUATION
          || c->hdr.stream_id != c->hb_stream)) {
    return proto(c, "a frame interrupted a header block");
  }
  // Everything held at once.
  size_t held = ghttp_buffer_size(c->hb) + ghttp_buffer_size(c->out);
  if (c->hdr.length > c->limits.max_buffered_bytes
      || held > c->limits.max_buffered_bytes - c->hdr.length) {
    return calm(c, "too many octets buffered");
  }
  c->have_header = true;
  *ready = true;
  return GHTTP_OK;
}

static GHTTP_Result feed_input(GHTTP_H2Conn * c, const void * data, size_t len,
    size_t * consumed, GHTTP_H2Event * event) {
  // Both outputs are written on every return, so none is ever stale.
  *consumed = 0;
  memset(event, 0, sizeof(*event));
  event->size = sizeof(*event);
  event->type = GHTTP_H2_EVENT_NEED_MORE;
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  if (c->n_unprocessed > 0) {
    // A client's streams the peer's GOAWAY left unanswered, one per call,
    // before any more input is read; in ascending order, so the caller can
    // retry in order.
    event->type = GHTTP_H2_EVENT_STREAM_UNPROCESSED;
    event->stream_id = c->unprocessed[c->unprocessed_head++];
    if (c->unprocessed_head == c->n_unprocessed) {
      c->unprocessed_head = 0;
      c->n_unprocessed = 0;
    }
    event->error_code = GHTTP_H2_REFUSED_STREAM;
    return GHTTP_OK;
  }
  const uint8_t * p = data;
  if (c->frame_done) {
    ghttp_buffer_clear(c->in);
    c->have_header = false;
    c->frame_done = false;
  }
  for (;;) {
    // A server reads the client's preface first, a byte at a time so that a
    // wrong byte is refused at the same place however the input is cut.
    if (c->role == GHTTP_H2_SERVER && c->preface_pos < GHTTP_H2_PREFACE_SIZE) {
      while ((*consumed) < len && c->preface_pos < GHTTP_H2_PREFACE_SIZE) {
        if (p[(*consumed)] != (uint8_t)GHTTP_H2_PREFACE[c->preface_pos]) {
          return proto(c, "invalid connection preface");
        }
        (*consumed)++;
        c->preface_pos++;
      }
      if (c->preface_pos < GHTTP_H2_PREFACE_SIZE) {
        break;
      }
    }

    if (!c->have_header) {
      bool ready;
      GHTTP_Result r = take_header(c, p, len, consumed, &ready);
      if (r != GHTTP_OK) {
        return r;
      }
      if (!ready) {
        break;
      }
    }
    size_t have = ghttp_buffer_size(c->in) - GHTTP_H2_FRAME_HEADER_SIZE;
    size_t need = c->hdr.length - have;
    size_t take = need < len - (*consumed) ? need : len - (*consumed);
    if (take > 0 && ghttp_buffer_append(c->in, p + (*consumed), take) != GHTTP_OK) {
      return oom(c);
    }
    (*consumed) += take;
    if (take < need) {
      break;
    }

    memset(&c->ev, 0, sizeof(c->ev));
    c->ev.size = sizeof(c->ev);
    c->ev.type = GHTTP_H2_EVENT_NEED_MORE;
    c->frame_done = true;
    GHTTP_Result r = process_frame(c);
    if (r == GHTTP_OK && c->failed != GHTTP_OK) {
      r = c->failed;  // a handler recorded a failure and still returned OK
    }
    if (r != GHTTP_OK) {
      return r;
    }
    if (c->ev.type != GHTTP_H2_EVENT_NEED_MORE) {
      if (c->ev.type == GHTTP_H2_EVENT_PING
          || c->ev.type == GHTTP_H2_EVENT_PING_ACK) {
        // The 8 octets live in the input buffer, which stays until the next feed.
        c->ev.data = (const uint8_t *)ghttp_buffer_data(c->in)
            + GHTTP_H2_FRAME_HEADER_SIZE;
      }
      *event = c->ev;
      return GHTTP_OK;
    }
    ghttp_buffer_clear(c->in);
    c->have_header = false;
    c->frame_done = false;
  }
  return GHTTP_OK;
}

GHTTP_Result ghttp_h2_conn_feed(GHTTP_H2Conn * c, const void * data, size_t len,
    size_t * consumed, GHTTP_H2Event * event) {
  if (!c || !consumed || !event || (!data && len > 0)) {
    return GHTTP_ERR_INVALID;
  }
  GHTTP_Result r = feed_input(c, data, len, consumed, event);
  c->in_total += *consumed;
  return r;
}

GHTTP_Result ghttp_h2_conn_pending(
    const GHTTP_H2Conn * c, GHTTP_H2Pending * out) {
  if (!c || !out) {
    return GHTTP_ERR_INVALID;
  }
  memset(out, 0, sizeof(*out));
  out->size = sizeof(*out);
  out->type = GHTTP_H2_PENDING_NONE;
  out->frame_type = -1;
  if (c->failed != GHTTP_OK) {
    return GHTTP_OK;
  }
  if (c->role == GHTTP_H2_SERVER && c->preface_pos < GHTTP_H2_PREFACE_SIZE) {
    out->type = GHTTP_H2_PENDING_PREFACE;
    out->received = c->preface_pos;
    return GHTTP_OK;  // the input's first octets: offset 0
  }
  // The octets of a frame still arriving. A frame just reported is complete,
  // though its bytes are kept until the next feed.
  size_t have = c->frame_done ? 0 : ghttp_buffer_size(c->in);
  if (have >= 4) {
    out->frame_type = ((const uint8_t *)ghttp_buffer_data(c->in))[3];
  }
  uint32_t stream = have >= GHTTP_H2_FRAME_HEADER_SIZE ? c->hdr.stream_id : 0;
  if (!c->settings_done) {
    out->type = GHTTP_H2_PENDING_SETTINGS;
    out->received = have;
  } else if (c->hb_active) {
    out->type = GHTTP_H2_PENDING_HEADER_BLOCK;
    out->stream_id = c->hb_stream;
    out->received = c->hb_wire + have;
  } else if (have > 0) {
    out->type = out->frame_type == GHTTP_H2_HEADERS
        ? GHTTP_H2_PENDING_HEADER_BLOCK : GHTTP_H2_PENDING_FRAME;
    out->stream_id = stream;
    out->received = have;
  } else {
    return GHTTP_OK;
  }
  out->offset = c->in_total - out->received;
  return GHTTP_OK;
}

GHTTP_Result ghttp_h2_conn_finish(const GHTTP_H2Conn * c) {
  if (!c) {
    return GHTTP_ERR_INVALID;
  }
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  bool in_preface = c->role == GHTTP_H2_SERVER && c->preface_pos > 0
      && c->preface_pos < GHTTP_H2_PREFACE_SIZE;
  // A frame whose last octet has arrived is complete (and its bytes are kept
  // only for the caller to read); anything else in the buffer is a stub.
  bool mid_frame = !c->frame_done && ghttp_buffer_size(c->in) > 0;
  return in_preface || mid_frame || c->hb_active ? GHTTP_ERR_CORRUPT : GHTTP_OK;
}

// ---------------------------------------------------------------------------
// Accessors
// ---------------------------------------------------------------------------

const GHTTP_Request * ghttp_h2_conn_request(const GHTTP_H2Conn * c) {
  return c && !c->req_withheld ? c->req : NULL;
}

const GHTTP_Response * ghttp_h2_conn_response(const GHTTP_H2Conn * c) {
  return c ? c->resp : NULL;
}

const GHTTP_Headers * ghttp_h2_conn_trailers(const GHTTP_H2Conn * c) {
  return c ? c->trailers : NULL;
}

GHTTP_Result ghttp_h2_conn_counts(
    const GHTTP_H2Conn * c, GHTTP_H2Counts * out) {
  if (!c || !out) {
    return GHTTP_ERR_INVALID;
  }
  *out = c->counts;
  out->size = sizeof(*out);
  return GHTTP_OK;
}

GHTTP_Result ghttp_h2_conn_error(
    const GHTTP_H2Conn * c, uint32_t * code, const char ** reason) {
  if (!c) {
    return GHTTP_ERR_INVALID;
  }
  if (code) {
    *code = c->err_code;
  }
  if (reason) {
    *reason = c->err_reason ? c->err_reason : "";
  }
  return c->failed;
}

const uint8_t * ghttp_h2_conn_output(const GHTTP_H2Conn * c, size_t * len) {
  if (len) {
    *len = c ? ghttp_buffer_size(c->out) : 0;
  }
  return c ? ghttp_buffer_data(c->out) : NULL;
}

void ghttp_h2_conn_output_consume(GHTTP_H2Conn * c, size_t n) {
  if (c) {
    ghttp_buffer_consume(c->out, n);
  }
}

size_t ghttp_h2_conn_output_size(const GHTTP_H2Conn * c) {
  return c ? ghttp_buffer_size(c->out) : 0;
}

void ghttp_h2_conn_tick(GHTTP_H2Conn * c, uint64_t now_ms) {
  if (!c) {
    return;
  }
  if (!c->clock_started || now_ms < c->interval_start
      || now_ms - c->interval_start >= c->limits.interval_ms) {
    c->clock_started = true;
    c->interval_start = now_ms;
    c->n_settings = 0;
    c->n_ping = 0;
    c->n_rst = 0;
    c->n_priority = 0;
    c->n_extension = 0;
    c->n_ignored_wu = 0;
  }
}

void ghttp_h2_conn_peer_settings(const GHTTP_H2Conn * c, GHTTP_H2Settings * out) {
  if (c && out) {
    *out = c->peer;
  }
}

void ghttp_h2_conn_local_settings(const GHTTP_H2Conn * c, GHTTP_H2Settings * out) {
  if (c && out) {
    *out = c->local;
  }
}

GHTTP_H2Role ghttp_h2_conn_role(const GHTTP_H2Conn * c) {
  return c ? c->role : GHTTP_H2_CLIENT;
}

int ghttp_h2_conn_stream_headers_sent(const GHTTP_H2Conn * c, uint32_t id) {
  const Stream * s = c ? stream_find_const(c, id) : NULL;
  return s && s->sent_headers;
}

int ghttp_h2_conn_can_send_extended_connect(const GHTTP_H2Conn * c) {
  return c && c->peer.enable_connect_protocol == 1
      && ghttp_h2_conn_can_open_stream(c);
}

int ghttp_h2_conn_can_open_stream(const GHTTP_H2Conn * c) {
  return c && c->role == GHTTP_H2_CLIENT && c->failed == GHTTP_OK
      && !c->goaway_received && c->next_local_id <= GHTTP_H2_MAX_STREAM_ID
      && c->nstreams < c->peer.max_concurrent_streams
      && c->nstreams < c->limits.max_streams
      && ghttp_buffer_size(c->out) <= c->limits.max_buffered_bytes;
}

size_t ghttp_h2_conn_stream_count(const GHTTP_H2Conn * c) {
  return c ? c->nstreams : 0;
}

int ghttp_h2_conn_stream_is_active(const GHTTP_H2Conn * c, uint32_t id) {
  return c && stream_find_const(c, id) != NULL;
}

int64_t ghttp_h2_conn_connection_send_window(const GHTTP_H2Conn * c) {
  return c ? c->send_window : 0;
}

int64_t ghttp_h2_conn_connection_recv_window(const GHTTP_H2Conn * c) {
  return c ? c->recv_window : 0;
}

GHTTP_Result ghttp_h2_conn_stream_windows(const GHTTP_H2Conn * c, uint32_t id,
    int64_t * send_window, int64_t * recv_window) {
  const Stream * s = c ? stream_find_const(c, id) : NULL;
  if (!s) {
    return GHTTP_ERR_INVALID;
  }
  if (send_window) {
    *send_window = stream_send_window(c, s);
  }
  if (recv_window) {
    *recv_window = s->recv_window;
  }
  return GHTTP_OK;
}

GHTTP_Result ghttp_h2_conn_stream_mode(
    const GHTTP_H2Conn * c, uint32_t id, GHTTP_H2StreamMode * mode) {
  const Stream * s = c ? stream_find_const(c, id) : NULL;
  if (!s || !mode) {
    return GHTTP_ERR_INVALID;
  }
  *mode = (GHTTP_H2StreamMode)s->mode;
  return GHTTP_OK;
}

GHTTP_Result ghttp_h2_conn_set_stream_mode(
    GHTTP_H2Conn * c, uint32_t id, GHTTP_H2StreamMode mode) {
  Stream * s = c ? stream_find(c, id) : NULL;
  if (!s || (mode != GHTTP_H2_STREAM_MESSAGE && mode != GHTTP_H2_STREAM_TUNNEL)) {
    return GHTTP_ERR_INVALID;
  }
  s->mode = (uint8_t)mode;
  return GHTTP_OK;
}

void ghttp_h2_conn_set_extension_handler(
    GHTTP_H2Conn * c, GHTTP_H2ExtensionFn fn, void * ctx) {
  if (c) {
    c->ext_fn = fn;
    c->ext_ctx = ctx;
  }
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

/** Encode c->send_list and write it as a header block on @p id. */
static GHTTP_Result send_block(
    GHTTP_H2Conn * c, uint32_t id, int end_stream) {
  size_t size = ghttp_h2msg_list_size(c->send_list);
  if (size > c->peer.max_header_list_size) {
    return GHTTP_ERR_LIMIT;  // the peer said it would not take it
  }
  if (ghttp_buffer_size(c->out) > c->limits.max_buffered_bytes) {
    return GHTTP_ERR_LIMIT;
  }
  ghttp_buffer_clear(c->enc_buf);
  GHTTP_Result r = ghttp_hpack_encode(c->enc, c->send_list, c->enc_buf);
  if (r != GHTTP_OK) {
    // The encoder's table and the peer's decoder can no longer agree.
    return conn_fail(c, GHTTP_H2_INTERNAL_ERROR, "header encoding failed", r);
  }
  r = ghttp_h2_write_header_block(c->out, id, ghttp_buffer_data(c->enc_buf),
      ghttp_buffer_size(c->enc_buf), end_stream, c->peer.max_frame_size);
  if (r != GHTTP_OK) {
    return conn_fail(c, GHTTP_H2_INTERNAL_ERROR, "header write failed", r);
  }
  return GHTTP_OK;
}

GHTTP_Result ghttp_h2_conn_send_request(GHTTP_H2Conn * c,
    const GHTTP_Request * request, const char * scheme, int end_stream,
    uint32_t * stream_id) {
  if (!c || !request || !stream_id || c->role != GHTTP_H2_CLIENT) {
    return GHTTP_ERR_INVALID;
  }
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  if (c->goaway_received || c->next_local_id > GHTTP_H2_MAX_STREAM_ID) {
    return GHTTP_ERR_INVALID;
  }
  if (ghttp_request_protocol(request) && c->peer.enable_connect_protocol != 1) {
    return GHTTP_ERR_INVALID;  // RFC 8441 section 3: not before the server said so
  }
  if (c->nstreams >= c->peer.max_concurrent_streams
      || c->nstreams >= c->limits.max_streams) {
    return GHTTP_ERR_LIMIT;
  }
  bool connect;
  GHTTP_Result r = ghttp_h2msg_build_request(
      c->allocator, request, scheme, c->send_list, &connect);
  if (r != GHTTP_OK) {
    return r;
  }
  if (streams_reserve(c) != GHTTP_OK || known_reserve(c) != GHTTP_OK) {
    return GHTTP_ERR_OOM;
  }
  uint32_t id = c->next_local_id;
  r = send_block(c, id, end_stream);
  if (r != GHTTP_OK) {
    return r;
  }
  c->next_local_id += 2;
  Stream * s = stream_add(c, id);
  s->sent_headers = true;
  s->is_head = strcmp(ghttp_request_method(request), "HEAD") == 0;
  s->connect = connect;
  s->local_ended = end_stream != 0;
  *stream_id = id;
  return GHTTP_OK;
}

GHTTP_Result ghttp_h2_conn_send_response(GHTTP_H2Conn * c, uint32_t stream_id,
    const GHTTP_Response * response, int end_stream) {
  if (!c || !response || c->role != GHTTP_H2_SERVER) {
    return GHTTP_ERR_INVALID;
  }
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  Stream * s = stream_find(c, stream_id);
  if (!s || s->local_ended || s->sent_headers) {
    return GHTTP_ERR_INVALID;
  }
  int status;
  GHTTP_Result r = ghttp_h2msg_build_response(
      c->allocator, response, c->send_list, &status);
  if (r != GHTTP_OK) {
    return r;
  }
  bool interim = status < 200;
  if (interim && end_stream) {
    return GHTTP_ERR_INVALID;
  }
  r = send_block(c, stream_id, end_stream);
  if (r != GHTTP_OK) {
    return r;
  }
  if (!interim) {
    s->sent_headers = true;
    if (s->connect && (status < 200 || status > 299)) {
      // A refused CONNECT is not a tunnel: what the client sends after it is
      // message content, as at a client whose CONNECT was refused.
      s->mode = GHTTP_H2_STREAM_MESSAGE;
    }
  }
  if (end_stream) {
    s->local_ended = true;
    return close_if_done(c, s);
  }
  return GHTTP_OK;
}

GHTTP_Result ghttp_h2_conn_send_trailers(
    GHTTP_H2Conn * c, uint32_t stream_id, const GHTTP_Headers * trailers) {
  if (!c || !trailers) {
    return GHTTP_ERR_INVALID;
  }
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  Stream * s = stream_find(c, stream_id);
  if (!s || s->local_ended || !s->sent_headers
      || s->mode == GHTTP_H2_STREAM_TUNNEL) {
    return GHTTP_ERR_INVALID;
  }
  GHTTP_Result r = ghttp_h2msg_build_trailers(c->allocator, trailers, c->send_list);
  if (r != GHTTP_OK) {
    return r;
  }
  r = send_block(c, stream_id, 1);
  if (r != GHTTP_OK) {
    return r;
  }
  s->local_ended = true;
  return close_if_done(c, s);
}

static size_t window_for(const GHTTP_H2Conn * c, const Stream * s) {
  int64_t w = stream_send_window(c, s);
  if (w > c->send_window) {
    w = c->send_window;
  }
  return w > 0 ? (size_t)w : 0;
}

size_t ghttp_h2_conn_send_window(const GHTTP_H2Conn * c, uint32_t stream_id) {
  const Stream * s = c ? stream_find_const(c, stream_id) : NULL;
  return s ? window_for(c, s) : 0;
}

GHTTP_Result ghttp_h2_conn_send_data(GHTTP_H2Conn * c, uint32_t stream_id,
    const void * data, size_t len, int end_stream, size_t * accepted) {
  if (!c || (!data && len > 0) || !accepted) {
    return GHTTP_ERR_INVALID;
  }
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  Stream * s = stream_find(c, stream_id);
  if (!s || s->local_ended || !s->sent_headers) {
    return GHTTP_ERR_INVALID;
  }
  size_t out_size = ghttp_buffer_size(c->out);
  size_t room = out_size < c->limits.max_buffered_bytes
      ? c->limits.max_buffered_bytes - out_size : 0;
  size_t take = len;
  size_t window = window_for(c, s);
  if (take > window) {
    take = window;
  }
  if (take > room) {
    take = room;
  }
  // NULL with len 0 is an empty final frame; adding an offset to NULL is not defined.
  const uint8_t * p = data ? (const uint8_t *)data : (const uint8_t *)"";
  size_t sent = 0;
  bool all = take == len;
  size_t max_frame = c->peer.max_frame_size;
  while (sent < take || (all && len == 0 && sent == 0 && end_stream)) {
    size_t n = take - sent < max_frame ? take - sent : max_frame;
    bool last = all && sent + n == take;
    GHTTP_Result r = ghttp_h2_write_data(
        c->out, stream_id, p + sent, n, last && end_stream, 0, 0);
    if (r != GHTTP_OK) {
      return conn_fail(c, GHTTP_H2_INTERNAL_ERROR, "DATA write failed", r);
    }
    sent += n;
    if (len == 0) {
      break;
    }
  }
  c->send_window -= (int64_t)take;
  s->send_offset -= (int64_t)take;
  *accepted = take;
  if (all && end_stream) {
    s->local_ended = true;
    return close_if_done(c, s);
  }
  return GHTTP_OK;
}

/**
 * Give back @p n octets of a stream's received data: its connection credit,
 * its stream credit, or both. Both counts are checked before either changes,
 * so a refused call changes nothing.
 */
static GHTTP_Result give_back(GHTTP_H2Conn * c, uint32_t stream_id, size_t n,
    bool connection, bool stream) {
  if (!c) {
    return GHTTP_ERR_INVALID;
  }
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  // Stream 0 is the connection, and a stream never opened is idle: both are
  // a caller's mistake. An even id is always idle here, because push is
  // never enabled, so a server opens no streams and a client accepts none.
  if (stream_id == 0) {
    return GHTTP_ERR_INVALID;
  }
  Stream * s = NULL;
  switch (classify(c, stream_id, &s)) {
    case SS_IDLE:
      return GHTTP_ERR_INVALID;
    case SS_CLOSED:
      // Its connection credit was returned when it closed, and a closed
      // stream has no window to restore.
      return GHTTP_OK;
    case SS_ACTIVE:
      break;
  }
  if ((connection && n > s->recv_conn_held)
      || (stream && n > s->recv_stream_held)) {
    return GHTTP_ERR_INVALID;
  }
  GHTTP_Result r = GHTTP_OK;
  if (connection) {
    s->recv_conn_held -= n;
    r = credit_connection(c, n);
  }
  if (r == GHTTP_OK && stream) {
    s->recv_stream_held -= n;
    r = credit_stream(c, s, n);
  }
  return r;
}

GHTTP_Result ghttp_h2_conn_consume(
    GHTTP_H2Conn * c, uint32_t stream_id, size_t n) {
  return give_back(c, stream_id, n, true, true);
}

GHTTP_Result ghttp_h2_conn_consume_connection(
    GHTTP_H2Conn * c, uint32_t stream_id, size_t n) {
  return give_back(c, stream_id, n, true, false);
}

GHTTP_Result ghttp_h2_conn_consume_stream(
    GHTTP_H2Conn * c, uint32_t stream_id, size_t n) {
  return give_back(c, stream_id, n, false, true);
}

GHTTP_Result ghttp_h2_conn_reset_stream(
    GHTTP_H2Conn * c, uint32_t stream_id, uint32_t error_code) {
  if (!c) {
    return GHTTP_ERR_INVALID;
  }
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  Stream * s = stream_find(c, stream_id);
  if (!s) {
    return GHTTP_ERR_INVALID;
  }
  if (ghttp_h2_write_rst_stream(c->out, stream_id, error_code) != GHTTP_OK) {
    return oom(c);
  }
  count_code(c->counts.resets_sent, error_code);
  if (c->hb_active && c->hb_stream == stream_id) {
    c->hb_kind = KIND_DISCARD;  // its block is still arriving: decode it, drop it
  }
  return stream_remove(c, stream_id, HOW_SENT_RST);
}

GHTTP_Result ghttp_h2_conn_refuse_stream(
    GHTTP_H2Conn * c, uint32_t stream_id, uint32_t error_code) {
  GHTTP_Result r = ghttp_h2_conn_reset_stream(c, stream_id, error_code);
  if (r == GHTTP_OK) {
    r = count_provoked(c);
  }
  // Uncounted or not, the replies are bounded by what the peer drains.
  return r == GHTTP_OK ? check_output(c) : r;
}

GHTTP_Result ghttp_h2_conn_count_refusal(GHTTP_H2Conn * c) {
  if (!c) {
    return GHTTP_ERR_INVALID;
  }
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  return count_provoked(c);
}

GHTTP_Result ghttp_h2_conn_ping(GHTTP_H2Conn * c, const uint8_t data[8]) {
  if (!c || !data) {
    return GHTTP_ERR_INVALID;
  }
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  if (ghttp_h2_write_ping(c->out, data, 0) != GHTTP_OK) {
    return oom(c);
  }
  return GHTTP_OK;
}

GHTTP_Result ghttp_h2_conn_announce_shutdown(
    GHTTP_H2Conn * c, const void * debug, size_t debug_len) {
  if (!c) {
    return GHTTP_ERR_INVALID;
  }
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  // Section 6.8 describes the announcement for a server, and only a server has
  // peer-initiated streams to wait for here (push is never enabled). After any
  // GOAWAY it would raise the last stream id, which the section forbids.
  // A frame larger than the peer's SETTINGS_MAX_FRAME_SIZE is an error to it
  // (section 4.2), so the debug data has to fit the peer's limit.
  if (c->role != GHTTP_H2_SERVER || c->goaway_sent
      || debug_len > c->peer.max_frame_size - 8) {
    return GHTTP_ERR_INVALID;
  }
  if (!goaway_fits(c, debug_len)) {
    return GHTTP_ERR_LIMIT;  // nothing sent; it may be sent without debug data
  }
  GHTTP_Result r = ghttp_h2_write_goaway(c->out, GHTTP_H2_MAX_STREAM_ID,
      GHTTP_H2_NO_ERROR, debug, debug_len);
  if (r == GHTTP_ERR_OOM) {
    return oom(c);
  }
  if (r != GHTTP_OK) {
    return r;
  }
  // Every stream id is at or below it, so streams the client opened before it
  // saw the frame are still accepted; ghttp_h2_conn_shutdown() later names
  // the real last one (goaway_id() takes the lower of the two).
  count_code(c->counts.goaways_sent, GHTTP_H2_NO_ERROR);
  c->goaway_sent = true;
  c->goaway_sent_last = GHTTP_H2_MAX_STREAM_ID;
  return GHTTP_OK;
}

GHTTP_Result ghttp_h2_conn_shutdown(GHTTP_H2Conn * c, uint32_t error_code,
    const void * debug, size_t debug_len) {
  if (!c) {
    return GHTTP_ERR_INVALID;
  }
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  // A frame larger than the peer's SETTINGS_MAX_FRAME_SIZE is an error to it
  // (section 4.2); the frame writer bounds only by the protocol's maximum.
  if (debug_len > c->peer.max_frame_size - 8) {
    return GHTTP_ERR_INVALID;
  }
  if (!goaway_fits(c, debug_len)) {
    return GHTTP_ERR_LIMIT;  // nothing sent; it may be sent without debug data
  }
  uint32_t last = goaway_id(c);
  GHTTP_Result r = ghttp_h2_write_goaway(c->out, last, error_code, debug, debug_len);
  if (r == GHTTP_ERR_OOM) {
    return oom(c);
  }
  if (r != GHTTP_OK) {
    return r;
  }
  count_code(c->counts.goaways_sent, error_code);
  c->goaway_sent = true;
  c->goaway_sent_last = last;
  return GHTTP_OK;
}

GHTTP_Result ghttp_h2_conn_send_extension_frame(GHTTP_H2Conn * c, uint8_t type,
    uint8_t flags, uint32_t stream_id, const void * payload, size_t len) {
  if (!c || type <= GHTTP_H2_CONTINUATION) {
    return GHTTP_ERR_INVALID;
  }
  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  if (len > c->peer.max_frame_size || (!payload && len > 0)) {
    return GHTTP_ERR_INVALID;
  }
  GHTTP_Result r = ghttp_h2_write_frame(
      c->out, type, flags, stream_id, payload, len);
  return r == GHTTP_ERR_OOM ? oom(c) : r;
}

bool ghttp_h2_conn_recv_accounting(const GHTTP_H2Conn * c, uint32_t stream_id,
    GHTTP_H2RecvAccounting * out) {
  if (!c || !out) {
    return false;
  }
  if (stream_id == 0) {
    uint64_t held = 0;
    for (size_t i = 0; i < c->nstreams; i++) {
      held += c->streams[i].recv_conn_held;
    }
    out->window = c->recv_window;
    out->unreturned = c->recv_unreturned;
    out->held = held;
    out->configured = c->limits.connection_window;
    return true;
  }
  const Stream * s = stream_find_const(c, stream_id);
  if (!s || s->remote_ended) {
    return false;  // an ended one's credit is no longer returned (credit_stream)
  }
  out->window = s->recv_window;
  out->unreturned = s->recv_unreturned;
  out->held = s->recv_stream_held;
  out->configured = c->recv_initial;
  return true;
}

bool ghttp_h2_conn_streams_consistent(const GHTTP_H2Conn * c, size_t * open) {
  size_t opened = 0;
  size_t remembered = 0;
  size_t forgotten = 0;
  *open = 0;
  for (size_t i = 0; i < c->n_known; i++) {
    const Known * k = &c->known[i];
    if (i > 0 && c->known[i - 1].id >= k->id) {
      return false;  // not in order: a stream would not be found
    }
    if (k->ref == KNOWN_FORGOTTEN) {
      forgotten++;
    } else if (k->ref >= KNOWN_CLOSED) {
      remembered++;
    } else if (k->ref >= c->nstreams || c->streams[k->ref].id != k->id
        || (k->id & 1u) == 0) {
      return false;
    } else {
      opened++;
    }
  }
  *open = opened;
  for (size_t i = 0; i < c->closed_count; i++) {
    ClosedHow how;
    if (!closed_find(c,
            c->closed[(c->closed_head + i) % c->limits.max_closed_streams], &how)) {
      return false;
    }
  }
  return opened == c->nstreams && remembered == c->closed_count
      && forgotten == c->n_forgotten;
}
