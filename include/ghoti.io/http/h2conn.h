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
 * @file h2conn.h
 *
 * An HTTP/2 connection: RFC 9113, for a client or a server, as bytes in and
 * bytes out. No socket, TLS, ALPN, clock or event loop: the caller reads bytes
 * from wherever and gives them to ghttp_h2_conn_feed(), writes whatever
 * ghttp_h2_conn_output() holds to wherever, and supplies a clock reading
 * through ghttp_h2_conn_tick() if the per-interval limits are to renew.
 *
 * Extended CONNECT (RFC 8441) is here: a server that sets
 * GHTTP_H2Limits::enable_connect_protocol sends SETTINGS_ENABLE_CONNECT_PROTOCOL
 * and accepts a CONNECT request that carries a `:protocol`; a client may send
 * one (a GHTTP_Request with ghttp_request_set_protocol()) once the server's
 * SETTINGS have said so. Such a stream, like a plain CONNECT, is a
 * GHTTP_H2_STREAM_TUNNEL: see "Tunnels" below. The codec checks the syntax of
 * the `:protocol` and reports it; what it means (`websocket`, for the WebSocket
 * of ws_h2.h) is the application's. The setting is a server's: from a client the
 * value 1 is a connection error, and the value 0 (which some libraries send in
 * every first SETTINGS) is ignored.
 *
 * The priority scheme of RFC 7540 is ignored, and a server says so in its
 * first SETTINGS with SETTINGS_NO_RFC7540_PRIORITIES = 1 (RFC 9218 section
 * 2.1). A value other than 0 or 1 from either peer is a connection error
 * PROTOCOL_ERROR. The priorities of RFC 9218 are not acted on; a
 * PRIORITY_UPDATE frame that breaks a rule of its section 7.1 is a connection
 * error, and any other is treated as a frame of an unknown type.
 *
 * Only the prior-knowledge start (RFC 9113 section 3.3) exists: the client
 * connection preface "PRI * HTTP/2.0", then SETTINGS. The `Upgrade: h2c` path
 * was removed from the protocol and is not here.
 *
 * ### The loop
 *
 * @code
 * for (;;) {
 *   // 1. whatever is waiting to be sent
 *   size_t n; const uint8_t * out = ghttp_h2_conn_output(c, &n);
 *   if (n) { write_all(out, n); ghttp_h2_conn_output_consume(c, n); }
 *   // 2. what arrived
 *   size_t off = 0;
 *   do {
 *     size_t used; GHTTP_H2Event ev;
 *     GHTTP_Result r = ghttp_h2_conn_feed(c, buf + off, got - off, &used, &ev);
 *     if (r != GHTTP_OK) { write the GOAWAY in the output, then close }
 *     off += used;
 *     switch (ev.type) { ... }
 *   } while (ev.type != GHTTP_H2_EVENT_NEED_MORE);
 * }
 * @endcode
 *
 * ### Errors
 *
 * A **connection error** is returned by ghttp_h2_conn_feed(): GHTTP_ERR_CORRUPT
 * for a protocol violation, GHTTP_ERR_LIMIT when a limit was reached,
 * GHTTP_ERR_OOM. The codec has already queued the GOAWAY (RFC 9113 section
 * 5.4.1) carrying the error code; ghttp_h2_conn_error() says which. The
 * connection is failed for good: it returns the same error to every later feed
 * and sends nothing more. The caller writes the output and closes.
 *
 * A **stream error** is an event (GHTTP_H2_EVENT_STREAM_ERROR) and the connection
 * carries on; the RST_STREAM has been queued. A reset by the peer is
 * GHTTP_H2_EVENT_STREAM_RESET.
 *
 * A header section over GHTTP_H2Limits::max_header_list_bytes,
 * max_header_count or max_cookie_fields is, in a response or a trailer
 * section, a stream error ENHANCE_YOUR_CALM, counted with the resets; the
 * block is decoded to its end, so the compression state is kept (RFC 9113
 * section 10.5.1). At a server a request's is a HEADERS event with
 * GHTTP_H2Event::header_list_too_large set, so that it can be answered 431 (RFC
 * 9110 section 5.4); a stream the server has reset, or above its GOAWAY, is
 * discarded as before. A
 * field over max_field_bytes, a block over max_header_block_bytes or
 * max_continuation_frames ends the connection.
 *
 * ### Flow control
 *
 * The codec tracks every window. The send functions refuse to write past one
 * (ghttp_h2_conn_send_data() returns how much it took), and
 * ghttp_h2_conn_send_window() says how much would be taken now; a
 * GHTTP_H2_EVENT_WINDOW_UPDATE says that a window opened. For receiving, credit
 * is returned automatically as data is delivered, unless
 * GHTTP_H2Limits::manual_flow_control is set, in which case the caller returns
 * it with ghttp_h2_conn_consume() as it uses the data.
 *
 * ### Tunnels
 *
 * A stream that answers a CONNECT with a 2xx (plain, RFC 9113 section 8.5, or
 * extended, RFC 8441) carries opaque octets in its DATA frames: there is no
 * content-length and no message body limit (the stream's flow-control window
 * and the connection's still apply, and the concurrent-stream, closed-stream
 * and rapid-reset limits count it like any other). END_STREAM from one side
 * half-closes the tunnel (the DATA or HEADERS event says `end_stream`), a
 * RST_STREAM aborts it (GHTTP_H2_EVENT_STREAM_RESET with the code), and trailers
 * are malformed. The HEADERS event that opens it says `tunnel`, and at a server
 * `protocol` for an Extended CONNECT.
 *
 * ### Extension seams
 *
 * Unknown frame types and unknown SETTINGS are not dropped: they go to the
 * handler set with ghttp_h2_conn_set_extension_handler(). A stream has a
 * GHTTP_H2StreamMode, so that CONNECT (and, later, the WebSocket of RFC 8441)
 * can carry opaque data past message framing. Server push and the
 * RFC 7540 priority scheme are each refused by one function in h2conn.c
 * (@c h2_refuse_push and @c h2_handle_priority). Settings, limits and the event
 * carry a size so that they can grow. documentation/rfc9113.md lists each.
 *
 * A connection is used from one thread at a time.
 */

#ifndef GHOTI_IO_GHTTP_H2CONN_H
#define GHOTI_IO_GHTTP_H2CONN_H

#include <ghoti.io/http/core.h>
#include <ghoti.io/http/h2frame.h>
#include <ghoti.io/http/headers.h>
#include <ghoti.io/http/macros.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum GHTTP_H2Role {
  GHTTP_H2_CLIENT,
  GHTTP_H2_SERVER
} GHTTP_H2Role;

/**
 * A set of the six SETTINGS of RFC 9113 section 6.5.2, and those of RFC 8441
 * and RFC 9218.
 */
typedef struct GHTTP_H2Settings {
  size_t size;  ///< sizeof(GHTTP_H2Settings); set by _default().
  uint32_t header_table_size;       ///< Default 4096.
  uint32_t enable_push;             ///< 0 or 1; default 1 (always 0 here).
  uint32_t max_concurrent_streams;  ///< Default UINT32_MAX: no limit.
  uint32_t initial_window_size;     ///< Default 65535.
  uint32_t max_frame_size;          ///< Default 16384.
  uint32_t max_header_list_size;    ///< Default UINT32_MAX: no limit.
  /**
   * SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441): 0 or 1; default 0. Taken out of
   * the reserved members, so that the size and the offsets of this struct are
   * what they were.
   */
  uint32_t enable_connect_protocol;
  /**
   * SETTINGS_NO_RFC7540_PRIORITIES (RFC 9218 section 2.1): 0 or 1; default 0.
   * A server here sends 1, since PRIORITY is ignored. Nothing here acts on the
   * peer's value. Taken out of the reserved members.
   */
  uint32_t no_rfc7540_priorities;
  uint64_t reserved[3];
} GHTTP_H2Settings;

/** The protocol's initial values (section 6.5.2). */
GHTTP_API void ghttp_h2_settings_default(GHTTP_H2Settings * settings);

/**
 * What this endpoint advertises and what it will tolerate. Every unbounded
 * quantity is here, and each is a hard cap. Initialise with
 * ghttp_h2_limits_default().
 *
 * The ones that count frames count them per interval: the interval is
 * @c interval_ms of the clock the caller supplies with ghttp_h2_conn_tick().
 * A caller that never ticks gets a count that never renews, so SETTINGS, PING,
 * RST_STREAM, PRIORITY, extension and ignored WINDOW_UPDATE frames are each
 * capped over the connection's whole life: unsafe for a long-lived
 * connection, safe in the sense that nothing is left unbounded. A backwards
 * clock reading also starts a new interval.
 */
typedef struct GHTTP_H2Limits {
  size_t size;  ///< sizeof(GHTTP_H2Limits); set by _default().

  // Advertised in SETTINGS.
  /** SETTINGS_MAX_FRAME_SIZE: the largest frame payload accepted, 16384 to 2^24 - 1. */
  size_t max_frame_size;
  /**
   * SETTINGS_MAX_HEADER_LIST_SIZE, and the cap on a decoded header list (name
   * + value + 32 per field). A section over it is a stream error.
   */
  size_t max_header_list_bytes;
  /** SETTINGS_HEADER_TABLE_SIZE: the decoder's dynamic table cap. */
  size_t max_table_size;
  /** SETTINGS_MAX_CONCURRENT_STREAMS: streams the peer may have open. */
  uint32_t max_concurrent_streams;
  /** SETTINGS_INITIAL_WINDOW_SIZE: each stream's receive window. */
  uint32_t initial_window_size;
  /** The connection's receive window, raised to this by a WINDOW_UPDATE at the start. At least 65535. */
  uint32_t connection_window;

  // Not advertised.
  /** The largest table the encoder will use, whatever the peer allows. */
  size_t max_encoder_table_size;
  /** Encoded octets of one header block (HEADERS plus CONTINUATIONs). */
  size_t max_header_block_bytes;
  /** CONTINUATION frames in one header block. */
  uint32_t max_continuation_frames;
  /**
   * Fields in one header block, `cookie` fields not counted. A block with more
   * is a stream error.
   */
  size_t max_header_count;
  /** One decoded field name or value. */
  size_t max_field_bytes;
  /** Octets of message content in one stream (not applied to a tunnel). */
  uint64_t max_body_bytes;
  /**
   * Octets held at once: a partial frame, a header block being gathered, and
   * queued output, input and output sharing this one limit. Must be at least
   * max_frame_size + 9 (a whole frame has to fit), or ghttp_h2_conn_create()
   * says GHTTP_ERR_INVALID. The caller must drain ghttp_h2_conn_output() for
   * input to be accepted: a peer that provokes replies faster than they are
   * written ends the connection with ENHANCE_YOUR_CALM.
   */
  size_t max_buffered_bytes;
  /** Streams open at once, both directions together. */
  uint32_t max_streams;
  /**
   * Closed streams remembered so that late frames on them can be told from
   * errors. Keep it above max_rst_per_interval: a burst of resets that
   * overflows the memory leaves frames for the forgotten streams to be
   * judged by the rule for "closed so long ago it is not remembered", which
   * discards them (a stream id at or below the highest forgotten one) rather
   * than failing the connection. Four octets each are allocated with the
   * connection, and up to 22 more for each as streams are opened;
   * remembering more does not make a frame slower.
   */
  uint32_t max_closed_streams;

  // Per interval.
  /** SETTINGS frames (ACKs included). */
  uint32_t max_settings_per_interval;
  /** PING frames (ACKs included). */
  uint32_t max_ping_per_interval;
  /**
   * RST_STREAM frames: the rapid-reset limit (CVE-2023-44487). Counted are the
   * frames the peer sends and the ones this endpoint sends because of what
   * the peer sent (a malformed request, a refused stream, a flow-control
   * violation), those the application sends with ghttp_h2_conn_refuse_stream()
   * and the refusals it reports with ghttp_h2_conn_count_refusal(), and every
   * header block over max_header_list_bytes,
   * max_header_count or max_cookie_fields, whatever became of its stream; a reset asked for with ghttp_h2_conn_reset_stream() is not counted, nor is the
   * REFUSED_STREAM answering a stream above the last id of a GOAWAY this
   * endpoint sent (RFC 9113 section 6.8 lets those be discarded; the output
   * limit still bounds them).
   */
  uint32_t max_rst_per_interval;
  /** DATA frames with no data and no END_STREAM in a row; any HEADERS, or DATA with data or END_STREAM, ends the run. */
  uint32_t max_empty_data_frames;
  /** PRIORITY frames (the scheme is deprecated; they are accepted and ignored). */
  uint32_t max_priority_per_interval;
  /** Frames of a type this library does not know (they go to the extension handler, if any). */
  uint32_t max_extension_per_interval;
  /** WINDOW_UPDATE frames for streams that no longer exist: they have no effect. */
  uint32_t max_ignored_window_updates_per_interval;
  /** Length of an interval. */
  uint32_t interval_ms;

  /** Non-zero: window credit is returned only by ghttp_h2_conn_consume(). */
  int manual_flow_control;

  // Extended CONNECT (RFC 8441). These two were taken out of the reserved
  // members: the size and the offsets of this struct are unchanged (for
  // `size`, a caller built before them leaves them at the defaults).
  /**
   * A server: advertise SETTINGS_ENABLE_CONNECT_PROTOCOL = 1 and accept a
   * `:protocol`. 0 or 1, anything else is GHTTP_ERR_INVALID. Default 0 (the
   * setting is not sent and `:protocol` is malformed), so a server behaves as
   * before until the application opts in. A client that sets it fails
   * ghttp_h2_conn_create() with GHTTP_ERR_INVALID: only a server sends the
   * setting.
   */
  int enable_connect_protocol;
  /**
   * The longest `:protocol` accepted, in octets; at least 1 (0 is
   * GHTTP_ERR_INVALID, as for the neighbouring caps). A longer one is a stream
   * error ENHANCE_YOUR_CALM. The default holds any registered Upgrade token.
   */
  size_t max_protocol_bytes;
  /**
   * `cookie` fields in one header block; a block with more is a stream error,
   * and 0 is GHTTP_ERR_INVALID, as for max_header_count. A sender may split the
   * Cookie field into one field per cookie (RFC 9113 section 8.2.3), so these
   * have a cap of their own; their octets count in max_header_list_bytes.
   */
  size_t max_cookie_fields;
  uint64_t reserved[2];
} GHTTP_H2Limits;

#define GHTTP_H2_DEFAULT_MAX_HEADER_LIST_BYTES 65536u
#define GHTTP_H2_DEFAULT_MAX_TABLE_SIZE 4096u
#define GHTTP_H2_DEFAULT_MAX_CONCURRENT_STREAMS 100u
#define GHTTP_H2_DEFAULT_MAX_HEADER_BLOCK_BYTES 65536u
#define GHTTP_H2_DEFAULT_MAX_CONTINUATION_FRAMES 16u
#define GHTTP_H2_DEFAULT_MAX_HEADER_COUNT 100u
#define GHTTP_H2_DEFAULT_MAX_FIELD_BYTES 16384u
#define GHTTP_H2_DEFAULT_MAX_BODY_BYTES ((uint64_t)16 << 20)
#define GHTTP_H2_DEFAULT_MAX_BUFFERED_BYTES ((size_t)1 << 20)
#define GHTTP_H2_DEFAULT_MAX_STREAMS 256u
#define GHTTP_H2_DEFAULT_MAX_CLOSED_STREAMS 512u
#define GHTTP_H2_DEFAULT_MAX_SETTINGS_PER_INTERVAL 32u
#define GHTTP_H2_DEFAULT_MAX_PING_PER_INTERVAL 32u
#define GHTTP_H2_DEFAULT_MAX_RST_PER_INTERVAL 200u
#define GHTTP_H2_DEFAULT_MAX_EMPTY_DATA_FRAMES 32u
#define GHTTP_H2_DEFAULT_MAX_PRIORITY_PER_INTERVAL 1000u
#define GHTTP_H2_DEFAULT_MAX_EXTENSION_PER_INTERVAL 1000u
#define GHTTP_H2_DEFAULT_MAX_IGNORED_WINDOW_UPDATES_PER_INTERVAL 1000u
#define GHTTP_H2_DEFAULT_INTERVAL_MS 10000u
#define GHTTP_H2_DEFAULT_MAX_PROTOCOL_BYTES 64u
#define GHTTP_H2_DEFAULT_MAX_COOKIE_FIELDS 256u

GHTTP_API void ghttp_h2_limits_default(GHTTP_H2Limits * limits);

/** How a stream's DATA relates to message framing. */
typedef enum GHTTP_H2StreamMode {
  /** An HTTP message: content-length is checked against the DATA received. */
  GHTTP_H2_STREAM_MESSAGE,
  /** Opaque data (a CONNECT tunnel): no message framing is applied. */
  GHTTP_H2_STREAM_TUNNEL
} GHTTP_H2StreamMode;

typedef enum GHTTP_H2EventType {
  /** Nothing more can be reported until more bytes arrive. */
  GHTTP_H2_EVENT_NEED_MORE = 0,
  /** The peer's SETTINGS were applied and acknowledged; see ghttp_h2_conn_peer_settings(). */
  GHTTP_H2_EVENT_SETTINGS,
  /** The peer acknowledged this endpoint's SETTINGS. */
  GHTTP_H2_EVENT_SETTINGS_ACK,
  /**
   * A header section decoded and validated. A server gets the request
   * (ghttp_h2_conn_request()), a client a response
   * (ghttp_h2_conn_response()); `interim` marks a 1xx. A new stream starts here.
   * `tunnel` is set when the stream is now a tunnel (a CONNECT request at a
   * server; a 2xx answer to a CONNECT at a client).
   */
  GHTTP_H2_EVENT_HEADERS,
  /** Message content: `data`, valid until the next feed. */
  GHTTP_H2_EVENT_DATA,
  /** A trailer section (ghttp_h2_conn_trailers()); the stream's last frame from the peer. */
  GHTTP_H2_EVENT_TRAILERS,
  /** The peer sent RST_STREAM with `error_code`. The stream is closed. */
  GHTTP_H2_EVENT_STREAM_RESET,
  /** This endpoint found a stream error, sent RST_STREAM with `error_code`, and closed the stream. */
  GHTTP_H2_EVENT_STREAM_ERROR,
  /** The peer sent GOAWAY: `last_stream_id`, `error_code`, `data` (debug). */
  GHTTP_H2_EVENT_GOAWAY,
  /** A PING arrived and its ACK is queued; `data` is its 8 octets. */
  GHTTP_H2_EVENT_PING,
  /** A PING ACK arrived; `data` is its 8 octets. */
  GHTTP_H2_EVENT_PING_ACK,
  /** A send window opened by `increment` on `stream_id` (0: the connection). */
  GHTTP_H2_EVENT_WINDOW_UPDATE,
  /**
   * A client's stream above the last_stream_id of the peer's GOAWAY: the peer
   * did not process it, so the request may be sent again on another
   * connection. One event per such stream, in the calls to ghttp_h2_conn_feed()
   * after the GOAWAY event (before more input is read); the stream is closed.
   */
  GHTTP_H2_EVENT_STREAM_UNPROCESSED
} GHTTP_H2EventType;

/** What ghttp_h2_conn_feed() reports. Filled in whole on every call that returns GHTTP_OK. */
typedef struct GHTTP_H2Event {
  size_t size;  ///< sizeof(GHTTP_H2Event) as the library wrote it.
  GHTTP_H2EventType type;
  uint32_t stream_id;
  int end_stream;           ///< HEADERS, DATA: the peer's last frame on the stream.
  int interim;              ///< HEADERS: a 1xx response.
  uint32_t error_code;      ///< STREAM_RESET, STREAM_ERROR, GOAWAY.
  uint32_t last_stream_id;  ///< GOAWAY.
  uint32_t increment;       ///< WINDOW_UPDATE.
  const uint8_t * data;     ///< DATA, GOAWAY, PING, PING_ACK.
  size_t data_len;
  /** HEADERS at a server: the request's :scheme and :authority, NUL-terminated,
   *  or NULL when absent. Valid until the next feed. */
  const char * scheme;
  const char * authority;
  /**
   * HEADERS at a server: the `:protocol` of an Extended CONNECT, NUL-terminated,
   * or NULL. Valid until the next feed. (With `tunnel`, taken out of the reserved
   * members, so that the offsets of this struct did not move; its size is
   * unchanged where a pointer is 8 octets.)
   */
  const char * protocol;
  /**
   * HEADERS: the request was a CONNECT (at a server), or the response was a 2xx
   * to a CONNECT (at a client). It does not mean the application has accepted
   * anything: a server that then refuses the CONNECT with a final non-2xx
   * response takes the stream out of tunnel mode (ghttp_h2_conn_stream_mode()),
   * and a client's refused CONNECT (any other status) never reports `tunnel`.
   */
  int tunnel;
  /**
   * HEADERS at a server: the request's header section was over
   * GHTTP_H2Limits::max_header_list_bytes, max_header_count or
   * max_cookie_fields. The block was decoded to its end, so the compression
   * state is kept, and the stream is open with nothing of the request kept:
   * ghttp_h2_conn_request() returns NULL for it (nothing of an earlier
   * request is left readable), and `scheme` and
   * `authority` are NULL. The caller answers it, with a 431 (Request Header
   * Fields Too Large, RFC 9110 section 5.4 and RFC 9113 section 10.5.1), and
   * resets the stream if the request is not complete. It is not counted with
   * the resets: what the caller answers, it counts
   * (ghttp_h2_conn_count_refusal()).
   */
  int header_list_too_large;
  uint64_t reserved[2];
} GHTTP_H2Event;

typedef struct GHTTP_H2Conn GHTTP_H2Conn;

/** What of the peer's input has begun and not finished. */
typedef enum GHTTP_H2PendingType {
  /** Nothing: the input so far ends on a frame boundary outside a header block. */
  GHTTP_H2_PENDING_NONE = 0,
  /** At a server, the 24 octets of the client's preface (from the start). */
  GHTTP_H2_PENDING_PREFACE,
  /** The peer's first SETTINGS frame, which ends its preface (RFC 9113 3.4). */
  GHTTP_H2_PENDING_SETTINGS,
  /**
   * A header block: a HEADERS frame and its CONTINUATIONs, up to the frame that
   * carries END_HEADERS (RFC 9113 section 4.3), whole frames or not.
   */
  GHTTP_H2_PENDING_HEADER_BLOCK,
  /** Any other frame. */
  GHTTP_H2_PENDING_FRAME
} GHTTP_H2PendingType;

/** What ghttp_h2_conn_pending() reports. */
typedef struct GHTTP_H2Pending {
  size_t size;  ///< sizeof(GHTTP_H2Pending) as the library wrote it.
  GHTTP_H2PendingType type;
  /**
   * The stream it belongs to; 0 for the connection's, and until the header of
   * a first frame has arrived whole.
   */
  uint32_t stream_id;
  /**
   * The type octet of the frame that is partly received; -1 if the input ends
   * between frames or before that frame's fourth octet.
   */
  int frame_type;
  /**
   * The octets of the peer's input before the first octet of what is pending.
   * Two readings with the same value are of the same thing, however much of it
   * has arrived in between.
   */
  uint64_t offset;
  /**
   * The octets of it received, frame headers and padding included: from the
   * first octet of the HEADERS frame for a header block.
   */
  uint64_t received;
  uint64_t reserved[2];
} GHTTP_H2Pending;

/**
 * The slots of each array of GHTTP_H2Counts: one for each error code of RFC
 * 9113 section 7 (GHTTP_H2ErrorCode, 0 to 13), and the last for every other.
 */
#define GHTTP_H2_COUNT_CODES 15

/** What ghttp_h2_conn_counts() reports, each by error code. */
typedef struct GHTTP_H2Counts {
  size_t size;  ///< sizeof(GHTTP_H2Counts) as the library wrote it.
  /** RST_STREAM frames queued: the caller's, and the connection's own. */
  uint64_t resets_sent[GHTTP_H2_COUNT_CODES];
  /** RST_STREAM frames that ended a stream: each reported as
   *  GHTTP_H2_EVENT_STREAM_RESET. One for a stream already ended is not. */
  uint64_t resets_received[GHTTP_H2_COUNT_CODES];
  /** GOAWAY frames queued: the caller's, and the one a failure queues. */
  uint64_t goaways_sent[GHTTP_H2_COUNT_CODES];
  /** GOAWAY frames received and valid. */
  uint64_t goaways_received[GHTTP_H2_COUNT_CODES];
} GHTTP_H2Counts;

GHTTP_API GHTTP_Result ghttp_h2_conn_create(const GHTTP_Allocator * allocator,
    GHTTP_H2Role role, const GHTTP_H2Limits * limits, GHTTP_H2Conn ** out);

GHTTP_API void ghttp_h2_conn_destroy(GHTTP_H2Conn * conn);

/**
 * Give the connection bytes from the peer; it uses a prefix of them and
 * reports at most one event.
 *
 * Call again with the rest until the event is GHTTP_H2_EVENT_NEED_MORE. The
 * events, and the output queued, are the same however the input is cut.
 *
 * @param[out] consumed Octets used. Written on every return, 0 when nothing
 *   was: after an error it is how far the input was read, and the connection
 *   is finished anyway.
 * @param[out] event What happened. Written on every return: zeroed (type
 *   GHTTP_H2_EVENT_NEED_MORE, size set) unless the call reported something,
 *   so it is never stale.
 * @return GHTTP_OK, or the connection error (see the file comment). Once an
 *   error has been returned, it is returned again and nothing is consumed.
 *   GHTTP_ERR_INVALID (a NULL argument) is the one return that writes
 *   neither output.
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_feed(GHTTP_H2Conn * conn, const void * data,
    size_t len, size_t * consumed, GHTTP_H2Event * event);

/**
 * The peer closed its side: was that at a frame boundary?
 *
 * Call it when the transport reports end of input. GHTTP_OK if the input ended
 * between frames and no header block was left open, GHTTP_ERR_CORRUPT if it
 * ended inside a frame, inside the connection preface or between a HEADERS
 * frame and the CONTINUATION that never came (the connection was cut, not
 * closed: there is nothing to send the peer, so no GOAWAY is queued), and the
 * connection's own error if it has failed. Nothing is changed.
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_finish(const GHTTP_H2Conn * conn);

/**
 * What the peer has begun and not finished: for a caller that bounds how long
 * each may take, since the connection has no clock. It covers input the
 * connection is holding in the middle of a frame, of which no event has told.
 *
 * Read it after ghttp_h2_conn_feed() has used all of its input. A header
 * block is reported as one from the fourth octet of its HEADERS frame, where
 * the frame's type arrives; before that it is a GHTTP_H2_PENDING_FRAME with
 * the same @c offset. A connection that has failed reports
 * GHTTP_H2_PENDING_NONE.
 *
 * @param[out] out Written whole.
 * @return GHTTP_OK, or GHTTP_ERR_INVALID for a NULL argument (nothing is
 *   written then).
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_pending(
    const GHTTP_H2Conn * conn, GHTTP_H2Pending * out);

/**
 * The RST_STREAM and GOAWAY frames of the connection so far, for a caller that
 * keeps statistics. The counts only rise, and can still be read once the
 * connection has failed: the GOAWAY that a failure queues is among them.
 *
 * @param[out] out Written whole.
 * @return GHTTP_OK, or GHTTP_ERR_INVALID for a NULL argument (nothing is
 *   written then).
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_counts(
    const GHTTP_H2Conn * conn, GHTTP_H2Counts * out);

/**
 * The request of the last GHTTP_H2_EVENT_HEADERS at a server. Valid until the
 * next feed. NULL for a request whose header section was too large
 * (GHTTP_H2Event::header_list_too_large): none of an earlier one is left.
 */
GHTTP_API const GHTTP_Request * ghttp_h2_conn_request(const GHTTP_H2Conn * conn);

/** The response of the last GHTTP_H2_EVENT_HEADERS at a client (a 1xx included). */
GHTTP_API const GHTTP_Response * ghttp_h2_conn_response(const GHTTP_H2Conn * conn);

/** The trailers of the last GHTTP_H2_EVENT_TRAILERS. */
GHTTP_API const GHTTP_Headers * ghttp_h2_conn_trailers(const GHTTP_H2Conn * conn);

/** The connection error that ended it: its code and a static reason; zero and "" if none. */
GHTTP_API GHTTP_Result ghttp_h2_conn_error(
    const GHTTP_H2Conn * conn, uint32_t * code, const char ** reason);

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/** The bytes waiting to be sent, and how many. Valid until the next call that queues output. */
GHTTP_API const uint8_t * ghttp_h2_conn_output(const GHTTP_H2Conn * conn, size_t * len);

/** The first @p n octets of the output were sent. */
GHTTP_API void ghttp_h2_conn_output_consume(GHTTP_H2Conn * conn, size_t n);

/** Octets queued and not yet consumed. */
GHTTP_API size_t ghttp_h2_conn_output_size(const GHTTP_H2Conn * conn);

/** The clock: milliseconds from any fixed starting point. Renews the per-interval counts. */
GHTTP_API void ghttp_h2_conn_tick(GHTTP_H2Conn * conn, uint64_t now_ms);

// ---------------------------------------------------------------------------
// Sending. All of these queue output; none blocks.
// ---------------------------------------------------------------------------

/**
 * Open a stream with a request (a client). The method, target and fields come
 * from @p request: an origin-form or asterisk target is the :path, an
 * absolute-form target gives :scheme, :authority and :path, an authority-form
 * target (CONNECT) the :authority. A `host` field becomes :authority when the
 * target gave none. Field names are lower-cased; a field that HTTP/2 forbids
 * (RFC 9113 section 8.2.2) is GHTTP_ERR_INVALID, never silently dropped.
 *
 * A request with a `:protocol` (ghttp_request_set_protocol()) is an Extended
 * CONNECT: its method must be CONNECT and its target origin-form or
 * absolute-form.
 *
 * @param scheme for the :scheme, unless the target names one or the method is
 *   CONNECT; NULL means "https".
 * @param[out] stream_id The new stream's identifier.
 * @return GHTTP_ERR_LIMIT when the peer's SETTINGS_MAX_CONCURRENT_STREAMS or
 *   MAX_HEADER_LIST_SIZE would be exceeded, or too much output is queued:
 *   nothing was sent, try again later. GHTTP_ERR_INVALID after GOAWAY, for a
 *   request that cannot be sent, and **for a request with a `:protocol` before
 *   the peer's SETTINGS have enabled it**: the one INVALID that is not a bug in
 *   the request, and the result vocabulary has no other word for it. Ask
 *   ghttp_h2_conn_can_send_extended_connect() first; it is true once the
 *   server's SETTINGS (the GHTTP_H2_EVENT_SETTINGS event) have said so.
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_send_request(GHTTP_H2Conn * conn,
    const GHTTP_Request * request, const char * scheme, int end_stream,
    uint32_t * stream_id);

/** Send a response (a server): final, or interim (1xx other than 101, no end_stream). */
GHTTP_API GHTTP_Result ghttp_h2_conn_send_response(GHTTP_H2Conn * conn,
    uint32_t stream_id, const GHTTP_Response * response, int end_stream);

/** Send a trailer section, which ends the stream. */
GHTTP_API GHTTP_Result ghttp_h2_conn_send_trailers(
    GHTTP_H2Conn * conn, uint32_t stream_id, const GHTTP_Headers * trailers);

/**
 * Send message content. At most as much as the stream's and the
 * connection's windows allow, in frames no larger than the peer accepts;
 * @p accepted says how much was taken, and the rest is the caller's to offer
 * again after a GHTTP_H2_EVENT_WINDOW_UPDATE. @p end_stream takes effect only
 * if all of @p data was accepted. An empty final frame is always accepted.
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_send_data(GHTTP_H2Conn * conn,
    uint32_t stream_id, const void * data, size_t len, int end_stream,
    size_t * accepted);

/** How many octets of DATA could be sent now on the stream: the smaller of its window and the connection's. */
GHTTP_API size_t ghttp_h2_conn_send_window(const GHTTP_H2Conn * conn, uint32_t stream_id);

/**
 * Return @p n octets of receive credit for a stream's data, to the connection
 * and to the stream together (manual flow control). The same as
 * ghttp_h2_conn_consume_connection() and ghttp_h2_conn_consume_stream() with
 * the same @p n, in one call. It needs both credits still held for @p n
 * octets: once ghttp_h2_conn_consume_connection() has returned a stream's
 * connection credit, return the rest of it with ghttp_h2_conn_consume_stream(),
 * not with this call, which would be refused.
 *
 * Credit is sent as WINDOW_UPDATE frames batched until at least half the
 * window is owed (no credit is sent for a stream the peer has ended, which
 * can carry no more DATA).
 *
 * @return GHTTP_OK, also for a stream that existed and has closed (its
 *   connection credit was returned when it closed; nothing more is).
 *   GHTTP_ERR_INVALID for a NULL connection; for stream 0, an even id (push is
 *   never enabled, so only odd streams carry DATA) or a stream never opened;
 *   or when @p n is more than the octets of the stream's DATA whose
 *   connection credit, or whose stream credit, is still held (nothing is
 *   returned then). The connection's error if it has failed; GHTTP_ERR_OOM.
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_consume(
    GHTTP_H2Conn * conn, uint32_t stream_id, size_t n);

/**
 * Return the connection credit only, for @p n octets of a stream's data
 * (manual flow control).
 *
 * The flow-control windows of a connection and of its streams are separate
 * (RFC 9113 sections 5.2 and 6.9), and when to return each is the receiver's
 * choice (section 5.2.1). A server that buffers a request body returns the
 * connection credit when the octets are buffered and the stream credit when
 * the application consumes them (ghttp_h2_conn_consume_stream()), so one
 * unread body holds its own stream's window and never the whole connection's.
 * The buffer is the caller's to bound: a stream whose connection credit has
 * gone back can still send up to its own window.
 *
 * @return As ghttp_h2_conn_consume(); GHTTP_ERR_INVALID when @p n is more
 *   than the stream's octets whose connection credit is still held. No stream
 *   credit is returned.
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_consume_connection(
    GHTTP_H2Conn * conn, uint32_t stream_id, size_t n);

/**
 * Return the stream credit only, for @p n octets of a stream's data (manual
 * flow control); see ghttp_h2_conn_consume_connection(). The two counts are
 * independent: neither call requires the other first.
 *
 * @return As ghttp_h2_conn_consume(); GHTTP_ERR_INVALID when @p n is more
 *   than the stream's octets whose stream credit is still held. No connection
 *   credit is returned.
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_consume_stream(
    GHTTP_H2Conn * conn, uint32_t stream_id, size_t n);

/**
 * Reset a stream with RST_STREAM, on the application's own account: it is not
 * counted against GHTTP_H2Limits::max_rst_per_interval. For a reset the peer
 * provoked, use ghttp_h2_conn_refuse_stream().
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_reset_stream(
    GHTTP_H2Conn * conn, uint32_t stream_id, uint32_t error_code);

/**
 * Reset a stream because of something the peer did: a request the application
 * will not serve (REFUSED_STREAM, RFC 9113 section 8.7), or one the peer let
 * stall. As ghttp_h2_conn_reset_stream(), and counted against
 * GHTTP_H2Limits::max_rst_per_interval with the peer's own resets and the
 * connection's. A peer that can make the other side reset streams at will has
 * the rapid-reset attack without sending a RST_STREAM.
 *
 * @return GHTTP_OK; GHTTP_ERR_LIMIT when this one passed the limit (the
 *   RST_STREAM and then the GOAWAY are in the output, and the connection has
 *   failed); otherwise as ghttp_h2_conn_reset_stream(), and nothing is
 *   counted when that fails.
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_refuse_stream(
    GHTTP_H2Conn * conn, uint32_t stream_id, uint32_t error_code);

/**
 * Count one refusal that is not a reset, such as an error response to a request
 * the application did not serve, against the same limit. It sends nothing.
 *
 * @return GHTTP_OK; GHTTP_ERR_LIMIT when this one passed the limit (the GOAWAY
 *   is in the output, after anything already queued, and the connection has
 *   failed); the connection's error if it had failed; GHTTP_ERR_INVALID for a
 *   NULL connection.
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_count_refusal(GHTTP_H2Conn * conn);

GHTTP_API GHTTP_Result ghttp_h2_conn_ping(GHTTP_H2Conn * conn, const uint8_t data[8]);

/**
 * Announce a graceful shutdown (a server): GOAWAY with the last stream id
 * 2^31-1 and NO_ERROR, the first of the two GOAWAY frames RFC 9113 section 6.8
 * describes. It tells the client to open no more streams, and refuses none:
 * a stream the client opened before the frame reached it is accepted as
 * before.
 *
 * The second step is ghttp_h2_conn_shutdown(), which names the last stream
 * actually accepted. Section 6.8 asks for at least one round-trip time in
 * between: send a PING (ghttp_h2_conn_ping()) after this, and call
 * ghttp_h2_conn_shutdown() when its acknowledgement arrives
 * (GHTTP_H2_EVENT_PING_ACK) or when the caller's own bound on waiting for it
 * runs out. Streams the client opens with ids above the last id the second
 * GOAWAY names are refused with REFUSED_STREAM. A connection error in between
 * sends a GOAWAY with the real id as well.
 *
 * @param debug Additional debug data for the frame, or NULL with @p debug_len 0.
 *   Debug data is optional; a GOAWAY without it is always sent.
 * @return GHTTP_OK. GHTTP_ERR_LIMIT, and nothing sent, when the frame with
 *   its debug data would carry the queued output past max_buffered_bytes
 *   (never for one without debug data). GHTTP_ERR_INVALID for a NULL connection, a client (only a
 *   server has streams of the peer's to wait for; a client ends with
 *   ghttp_h2_conn_shutdown()), after any GOAWAY has been sent (after one with
 *   a real id, 2^31-1 would raise it, which section 6.8 forbids; after an
 *   announcement, it would say nothing new), or for debug data longer than
 *   the peer's SETTINGS_MAX_FRAME_SIZE less the 8 octets before it. The
 *   connection's error if it has failed; GHTTP_ERR_OOM.
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_announce_shutdown(
    GHTTP_H2Conn * conn, const void * debug, size_t debug_len);

/**
 * Send GOAWAY with the highest peer-initiated stream accepted so far. Streams
 * the peer opens with ids above it are refused. The connection stays usable for what is
 * in flight; the caller closes it when that is done. The last stream id of a
 * GOAWAY never rises (RFC 9113 section 6.8): a later call, and the GOAWAY a
 * connection error sends, carry the id of the first one or lower.
 *
 * @param debug Additional debug data for the frame, or NULL with @p debug_len 0.
 * @return GHTTP_OK. GHTTP_ERR_INVALID for a NULL connection, or for debug data
 *   longer than the peer's SETTINGS_MAX_FRAME_SIZE less the 8 octets before
 *   it (a larger frame is an error to the peer, section 4.2); GHTTP_ERR_LIMIT
 *   when the frame with its debug data would carry the queued output past
 *   max_buffered_bytes (never for one without debug data, so ending a
 *   connection is never refused for want of room); nothing is sent then. The
 *   connection's error if it has failed; GHTTP_ERR_OOM.
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_shutdown(GHTTP_H2Conn * conn,
    uint32_t error_code, const void * debug, size_t debug_len);

/**
 * Send a frame of a type this document does not define (an extension).
 * GHTTP_ERR_INVALID for a defined type or a payload longer than the peer's
 * SETTINGS_MAX_FRAME_SIZE.
 */
GHTTP_API GHTTP_Result ghttp_h2_conn_send_extension_frame(GHTTP_H2Conn * conn,
    uint8_t type, uint8_t flags, uint32_t stream_id, const void * payload,
    size_t len);

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/** The peer's settings as last applied. */
GHTTP_API void ghttp_h2_conn_peer_settings(
    const GHTTP_H2Conn * conn, GHTTP_H2Settings * out);

/** This endpoint's settings, as advertised. */
GHTTP_API void ghttp_h2_conn_local_settings(
    const GHTTP_H2Conn * conn, GHTTP_H2Settings * out);

/**
 * Whether a request with a `:protocol` may be sent now: the peer's SETTINGS
 * have said SETTINGS_ENABLE_CONNECT_PROTOCOL = 1 (RFC 8441 section 3), and
 * ghttp_h2_conn_can_open_stream(). ghttp_h2_conn_send_request() refuses such a
 * request with GHTTP_ERR_INVALID before that.
 */
GHTTP_API int ghttp_h2_conn_can_send_extended_connect(const GHTTP_H2Conn * conn);

/** Which end this connection is. */
GHTTP_API GHTTP_H2Role ghttp_h2_conn_role(const GHTTP_H2Conn * conn);

/**
 * Whether this end has sent the headers that let it send DATA on the stream:
 * the request (a client) or the final response (a server). 0 for a stream that
 * is not active.
 */
GHTTP_API int ghttp_h2_conn_stream_headers_sent(
    const GHTTP_H2Conn * conn, uint32_t stream_id);

/** Whether ghttp_h2_conn_send_request() would be accepted now. */
GHTTP_API int ghttp_h2_conn_can_open_stream(const GHTTP_H2Conn * conn);

/** Streams that are open or half-closed. */
GHTTP_API size_t ghttp_h2_conn_stream_count(const GHTTP_H2Conn * conn);

/** Whether the stream is open or half-closed (both directions: ended = closed). */
GHTTP_API int ghttp_h2_conn_stream_is_active(
    const GHTTP_H2Conn * conn, uint32_t stream_id);

/** The connection's send window, or the stream's receive window, for tests and diagnostics; negative is possible after a SETTINGS change. */
GHTTP_API int64_t ghttp_h2_conn_connection_send_window(const GHTTP_H2Conn * conn);
GHTTP_API int64_t ghttp_h2_conn_connection_recv_window(const GHTTP_H2Conn * conn);

/** A stream's windows; GHTTP_ERR_INVALID if it is not active. */
GHTTP_API GHTTP_Result ghttp_h2_conn_stream_windows(const GHTTP_H2Conn * conn,
    uint32_t stream_id, int64_t * send_window, int64_t * recv_window);

GHTTP_API GHTTP_Result ghttp_h2_conn_stream_mode(
    const GHTTP_H2Conn * conn, uint32_t stream_id, GHTTP_H2StreamMode * mode);

/** Change a stream's mode: the seam for extensions that carry non-message data. */
GHTTP_API GHTTP_Result ghttp_h2_conn_set_stream_mode(
    GHTTP_H2Conn * conn, uint32_t stream_id, GHTTP_H2StreamMode mode);

// ---------------------------------------------------------------------------
// Extensions
// ---------------------------------------------------------------------------

typedef enum GHTTP_H2ExtensionKind {
  GHTTP_H2_EXT_FRAME,   ///< A frame of an unknown type.
  GHTTP_H2_EXT_SETTING  ///< A setting with an unknown identifier.
} GHTTP_H2ExtensionKind;

typedef struct GHTTP_H2Extension {
  size_t size;
  GHTTP_H2ExtensionKind kind;
  GHTTP_H2FrameHeader frame;  ///< EXT_FRAME.
  const uint8_t * payload;    ///< EXT_FRAME; valid during the call only.
  size_t payload_len;
  uint16_t setting_id;        ///< EXT_SETTING.
  uint32_t setting_value;
} GHTTP_H2Extension;

typedef void (*GHTTP_H2ExtensionFn)(void * ctx, const GHTTP_H2Extension * ext);

/**
 * Where unknown frames and settings go (RFC 9113 section 5.5 says to ignore
 * them; the handler sees them first). NULL restores ignoring. The handler is
 * called from inside ghttp_h2_conn_feed() and must not call into the connection.
 */
GHTTP_API void ghttp_h2_conn_set_extension_handler(
    GHTTP_H2Conn * conn, GHTTP_H2ExtensionFn fn, void * ctx);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHTTP_H2CONN_H
