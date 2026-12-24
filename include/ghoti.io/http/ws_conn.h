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
 * @file ws_conn.h
 *
 * A WebSocket connection: RFC 6455 sections 5 to 7 and the permessage-deflate
 * extension of RFC 7692, for a client or a server, as bytes in and bytes out.
 * No socket, TLS, clock, thread or event loop: the caller reads bytes from
 * wherever and gives them to ghttp_ws_conn_feed(), writes whatever
 * ghttp_ws_conn_output() holds to wherever, and supplies a clock reading
 * through ghttp_ws_conn_tick() if the per-interval limit is to renew.
 *
 * The connection starts after the opening handshake (ws_handshake.h) and does
 * not care what carried it: the bytes after an HTTP/1.1 request head, or the
 * DATA of an HTTP/2 stream.
 *
 * ### The loop
 *
 * @code
 * for (;;) {
 *   // 1. whatever is waiting to be sent
 *   size_t n; const uint8_t * out = ghttp_ws_conn_output(c, &n);
 *   if (n) { write_all(out, n); ghttp_ws_conn_output_consume(c, n); }
 *   // 2. what arrived
 *   size_t off = 0;
 *   do {
 *     size_t used; GHTTP_WsEvent ev;
 *     GHTTP_Result r = ghttp_ws_conn_feed(c, buf + off, got - off, &used, &ev);
 *     if (r != GHTTP_OK) { write the Close in the output, then close }
 *     off += used;
 *     switch (ev.type) { ... }
 *   } while (ev.type != GHTTP_WS_EVENT_NEED_MORE);
 * }
 * @endcode
 *
 * ### Messages
 *
 * A message is delivered whole, after reassembly from its fragments and, when
 * permessage-deflate was agreed, after decompression: one event per message,
 * the same however the input was cut. A text message has been checked to be
 * valid UTF-8 (a code point may span fragments and feeds), and the check runs
 * on the octets as they arrive, so an invalid message is refused at the
 * octet and not at its end. The size of a message is capped by
 * GHTTP_WsLimits::max_message_bytes after decompression. A message larger
 * than that cannot be received, whether it is delivered whole or in parts
 * (ghttp_ws_conn_set_streaming()).
 *
 * ### Errors and closing
 *
 * A **connection error** is returned by ghttp_ws_conn_feed(): GHTTP_ERR_CORRUPT
 * for a protocol violation, GHTTP_ERR_LIMIT when a limit was reached,
 * GHTTP_ERR_OOM. The codec has already queued the Close frame carrying the
 * close code (RFC 6455 section 7.4; 1002 protocol error, 1007 invalid
 * payload data, 1008 policy violation, 1009 message too big, 1011
 * internal); ghttp_ws_conn_error() says which. The connection is failed
 * for good: it returns the same error to every later feed and sends nothing
 * more. The caller writes the output and closes the transport.
 *
 * Queueing that Close is best effort: with no memory to build it the error
 * is still returned and the output has no Close, which is no worse for a
 * caller that closes the transport on the error as it must.
 *
 * The close handshake (section 7.1): a Close from the peer is reported as
 * GHTTP_WS_EVENT_CLOSE and answered with a Close that has been queued; a
 * Close this endpoint starts with ghttp_ws_conn_close() waits for the peer's.
 * When both have gone the state is GHTTP_WS_STATE_CLOSED and the server closes
 * the transport (section 7.1.1). The peer's Close is the end of what it may say:
 * any octet that follows it, in the same read as the Close or in a later one,
 * fails the connection with 1002 ("data after a Close frame"), even when the
 * handshake has completed: a feed returns the Close event and consumes only
 * the Close, and the next feed that offers more is the one that fails. So a
 * closure that has trailing bytes is reported as a failure, and
 * ghttp_ws_conn_finish() then says GHTTP_ERR_CORRUPT; a closure with nothing
 * after the Close is clean (GHTTP_WS_STATE_CLOSED, finish GHTTP_OK).
 *
 * ### Pongs
 *
 * A Pong answers the most recent Ping (RFC 6455 section 5.5.3 allows it): when
 * a Ping arrives while the Pong for an earlier one has not yet begun to be
 * written, that Pong is replaced, so a peer that Pings faster than the output
 * is taken cannot fill the queue with Pongs. Every Ping is still reported. A
 * caller that takes the output after every event, as the loop above does, sees
 * one Pong per Ping.
 *
 * ### What is left behind
 *
 * Messages, control payloads and compressed data are held in blocks from the
 * connection's allocator. The pieces that a call unmasks, compresses or
 * decompresses through on the stack are overwritten before it returns, on an
 * error too, so an allocator that overwrites what it frees covers all of it
 * (allocator.h).
 *
 * ### Extension seams
 *
 * Extensions other than permessage-deflate are negotiated through the hook of
 * ws_handshake.h; the reserved bits one claims are let through and reported
 * in GHTTP_WsEvent::rsv. A connection is used from one thread at a time.
 */

#ifndef GHOTI_IO_GHTTP_WS_CONN_H
#define GHOTI_IO_GHTTP_WS_CONN_H

#include <ghoti.io/http/allocator.h>
#include <ghoti.io/http/core.h>
#include <ghoti.io/http/macros.h>
#include <ghoti.io/http/ws_frame.h>
#include <ghoti.io/http/ws_handshake.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Which end this is. A client masks what it sends and refuses masked frames; a server the reverse. */
typedef enum GHTTP_WsRole {
  GHTTP_WS_CLIENT,
  GHTTP_WS_SERVER
} GHTTP_WsRole;

/** What kind of message is sent. */
typedef enum GHTTP_WsMessageType {
  GHTTP_WS_MESSAGE_TEXT = 1,
  GHTTP_WS_MESSAGE_BINARY = 2
} GHTTP_WsMessageType;

/** What a call to ghttp_ws_conn_feed() reports. */
typedef enum GHTTP_WsEventType {
  /** Nothing more can be reported until more bytes arrive. */
  GHTTP_WS_EVENT_NEED_MORE = 0,
  /** A text message: `data`, valid UTF-8, valid until the next feed. */
  GHTTP_WS_EVENT_TEXT,
  /** A binary message: `data`, valid until the next feed. */
  GHTTP_WS_EVENT_BINARY,
  /** A Ping arrived and its Pong is queued; `data` is its payload. */
  GHTTP_WS_EVENT_PING,
  /** A Pong arrived; `data` is its payload. */
  GHTTP_WS_EVENT_PONG,
  /**
   * The peer's Close: `code` (1005 if it carried none) and `data`, the reason.
   * If this endpoint had not sent a Close, the reply is queued.
   */
  GHTTP_WS_EVENT_CLOSE
} GHTTP_WsEventType;

/** What ghttp_ws_conn_feed() reports. Filled in whole on every call that returns GHTTP_OK. */
typedef struct GHTTP_WsEvent {
  size_t size;  ///< sizeof(GHTTP_WsEvent) as the library wrote it.
  GHTTP_WsEventType type;
  const uint8_t * data;  ///< The message, the payload or the close reason; valid until the next feed.
  size_t data_len;
  uint16_t code;         ///< CLOSE: the status code; 1005 when the frame had none.
  int compressed;        ///< TEXT, BINARY: the message arrived compressed.
  uint32_t fragments;    ///< TEXT, BINARY: the frames it arrived in.
  uint8_t rsv;           ///< TEXT, BINARY: the RSV2 and RSV3 bits of its first frame, as an extension claimed them.
  int more;              ///< TEXT, BINARY: a part of a streamed message, and more of it follows (see ghttp_ws_conn_set_streaming()). Always 0 for whole messages.
  uint32_t reserved32;
  uint64_t reserved[3];
} GHTTP_WsEvent;

/** Where the closing handshake stands. */
typedef enum GHTTP_WsState {
  GHTTP_WS_STATE_OPEN,     ///< Neither side has sent a Close.
  GHTTP_WS_STATE_CLOSING,  ///< One Close has gone, in either direction, and the other has not.
  GHTTP_WS_STATE_CLOSED,   ///< Both have: the transport may be closed.
  GHTTP_WS_STATE_FAILED    ///< A connection error ended it; see ghttp_ws_conn_error().
} GHTTP_WsState;

/** Which of ::GHTTP_WsLimits was passed where a connection closed with 1009. */
typedef enum GHTTP_WsSizeLimit {
  GHTTP_WS_SIZE_NONE,      ///< None: it did not fail, or not for this.
  GHTTP_WS_SIZE_FRAME,     ///< `max_frame_payload`.
  GHTTP_WS_SIZE_MESSAGE,   ///< `max_message_bytes`.
  GHTTP_WS_SIZE_FRAGMENTS, ///< `max_fragments`.
  GHTTP_WS_SIZE_EXPANSION  ///< `max_expansion_ratio`.
} GHTTP_WsSizeLimit;

/** A WebSocket connection. Opaque. */
typedef struct GHTTP_WsConn GHTTP_WsConn;

/** A source of random octets for masking keys. */
typedef GHTTP_Result (*GHTTP_WsRandomFn)(void * ctx, void * out, size_t n);

/**
 * Create a connection.
 *
 * @param allocator The allocator, or NULL for the default; the compressor
 *   uses it too.
 * @param role Which end.
 * @param limits The limits, or NULL for the defaults. Copied.
 * @param negotiated What the handshake agreed, or NULL for no extension.
 * @param[out] out The connection; free with ghttp_ws_conn_destroy().
 * @return GHTTP_OK; GHTTP_ERR_INVALID for a NULL @p out or limits that cannot
 *   work (a zero where the connection needs room); GHTTP_ERR_OOM.
 */
GHTTP_API GHTTP_Result ghttp_ws_conn_create(const GHTTP_Allocator * allocator,
    GHTTP_WsRole role, const GHTTP_WsLimits * limits,
    const GHTTP_WsNegotiated * negotiated, GHTTP_WsConn ** out);

/** Free a connection. NULL is ignored. */
GHTTP_API void ghttp_ws_conn_destroy(GHTTP_WsConn * conn);

/**
 * Replace the source of masking keys, which is the kernel generator. A client
 * must use a source an attacker cannot predict (RFC 6455 section 10.3); this is
 * for a test that needs reproducible bytes.
 */
GHTTP_API void ghttp_ws_conn_set_random(
    GHTTP_WsConn * conn, GHTTP_WsRandomFn fn, void * ctx);

/**
 * Deliver messages in parts of at most @p part_bytes octets, and so hold at
 * most that much of a message, instead of whole.
 *
 * With 0, the default, a message is one event when its last frame has been
 * read, and the codec holds all of it, up to GHTTP_WsLimits::max_message_bytes.
 * With a part size, a TEXT or BINARY event carries the next part of the
 * message and GHTTP_WsEvent::more says whether another follows; the last part
 * has `more` 0 and is the one that carries `fragments`. The parts joined are
 * the message. Every part but the last is nonempty, no part is larger than
 * @p part_bytes, and a part of a text message ends at the end of a character,
 * so is valid UTF-8 on its own (a part may therefore be up to three octets
 * short of @p part_bytes). A text message is still checked as it arrives, so
 * a part is never delivered that a later octet could make invalid, and an
 * invalid message is refused at the octet whether or not its earlier parts
 * have gone to the caller. The message's size limit applies to the whole
 * message, not to a part.
 *
 * Where the parts end depends on the octets of the message and on this size,
 * and not on how the input was cut into calls to ghttp_ws_conn_feed(). The
 * messages that arrive compressed are decompressed a part at a time: what the
 * codec holds is a part, the decompressor's state, and one unit of input.
 * A call that returns a part may not have taken all it was offered; the
 * caller offers the rest again, as it does for any event.
 *
 * A compressed message that is wrong twice over (its data, or its size, and
 * its text) is refused for one of the two, and delivery in parts can meet the
 * other one first than whole delivery does: the decompressor is called at
 * other points.
 *
 * Control frames between the frames of a message are reported between its
 * parts as they always are. A Close that arrives inside a message ends the
 * message: the parts already delivered are not retracted and no last part
 * follows, so a caller that must have whole messages takes them whole.
 *
 * @param part_bytes 0, or at least 4 (the longest UTF-8 character, so that a
 *   part of a text message can always end at one).
 * @return GHTTP_OK; GHTTP_ERR_INVALID for a NULL connection, 1 to 3 or a size
 *   so large that one more than it cannot be held, or a message being in progress.
 */
GHTTP_API GHTTP_Result ghttp_ws_conn_set_streaming(GHTTP_WsConn * conn, size_t part_bytes);

/**
 * Messages shorter than this are sent uncompressed when permessage-deflate is
 * agreed (ghttp_ws_conn_send_message() only). Default 0: compress them all.
 */
GHTTP_API void ghttp_ws_conn_set_compress_min(GHTTP_WsConn * conn, size_t bytes);

/**
 * Give the connection bytes from the peer; it uses a prefix of them and
 * reports at most one event.
 *
 * Call again with the rest until the event is GHTTP_WS_EVENT_NEED_MORE. The
 * events, and the output queued, are the same however the input is cut.
 *
 * @param conn The connection.
 * @param data The bytes from the peer; may be NULL if @p len is 0.
 * @param len How many.
 * @param[out] consumed Octets used. Written on every return.
 * @param[out] event What happened. Written on every return: zeroed (type
 *   GHTTP_WS_EVENT_NEED_MORE, size set) unless the call reported something.
 * @return GHTTP_OK, or the connection error (see the file comment). Once an
 *   error has been returned it is returned again and nothing is consumed.
 *   GHTTP_ERR_INVALID (a NULL argument) is the one return that is not sticky.
 */
GHTTP_API GHTTP_Result ghttp_ws_conn_feed(GHTTP_WsConn * conn, const void * data,
    size_t len, size_t * consumed, GHTTP_WsEvent * event);

/**
 * The input has ended. GHTTP_OK if the closing handshake completed;
 * GHTTP_ERR_CORRUPT otherwise: the transport was closed without it (close
 * code 1006, which is never sent). Queues nothing. It does not say whether the
 * connection was still open or had failed: both are abnormal ends; ask
 * ghttp_ws_conn_state() (GHTTP_WS_STATE_FAILED, or OPEN or CLOSING) and
 * ghttp_ws_conn_error() for which.
 */
GHTTP_API GHTTP_Result ghttp_ws_conn_finish(const GHTTP_WsConn * conn);

/** The connection error that ended it: its close code and a static reason; zero and "" if none. */
GHTTP_API GHTTP_Result ghttp_ws_conn_error(
    const GHTTP_WsConn * conn, uint16_t * code, const char ** reason);

/** The limit whose passing ended @p conn; ::GHTTP_WS_SIZE_NONE for any other end, or NULL. */
GHTTP_API GHTTP_WsSizeLimit ghttp_ws_conn_size_limit(const GHTTP_WsConn * conn);

/** Which end this connection is. GHTTP_ERR_INVALID for a NULL argument. */
GHTTP_API GHTTP_Result ghttp_ws_conn_role(const GHTTP_WsConn * conn, GHTTP_WsRole * role);

/** Where the closing handshake stands. */
GHTTP_API GHTTP_WsState ghttp_ws_conn_state(const GHTTP_WsConn * conn);

/** Whether permessage-deflate is in use on this connection. */
GHTTP_API int ghttp_ws_conn_deflate_active(const GHTTP_WsConn * conn);

/**
 * Whether octets of a frame, header or payload, have been consumed and the
 * frame is not complete: 0 before the first octet of a frame and after the
 * last, whatever came before it, and once the connection has failed.
 *
 * A fragmented message completes frames that report no event, and a frame
 * that completes is not followed by one that has begun, so the events cannot
 * say where a frame starts or ends; this can. A caller that holds a peer to
 * a clock for the frame it is in the middle of (one octet a second inside a
 * long frame is a peer holding the connection) asks this after every feed,
 * and starts that clock when the answer becomes 1 and stops it when it
 * becomes 0. The answer is the same however the input was cut.
 *
 * When a part of a streamed message is reported with the frame's last octet,
 * the frame is over as far as the peer is concerned: this is 0 although the
 * codec has its end still to handle on the next call.
 */
GHTTP_API int ghttp_ws_conn_in_frame(const GHTTP_WsConn * conn);

/** The clock: milliseconds from any fixed starting point. Renews the per-interval count. */
GHTTP_API void ghttp_ws_conn_tick(GHTTP_WsConn * conn, uint64_t now_ms);

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/** The bytes waiting to be sent, and how many. Valid until the next call that queues output. */
GHTTP_API const uint8_t * ghttp_ws_conn_output(const GHTTP_WsConn * conn, size_t * len);

/** The first @p n octets of the output were sent. */
GHTTP_API void ghttp_ws_conn_output_consume(GHTTP_WsConn * conn, size_t n);

/** Octets queued and not yet consumed. */
GHTTP_API size_t ghttp_ws_conn_output_size(const GHTTP_WsConn * conn);

// ---------------------------------------------------------------------------
// Sending. All of these queue output; none blocks.
// ---------------------------------------------------------------------------

/**
 * Send one message in one frame, compressed if permessage-deflate was agreed
 * and the message is at least the threshold of ghttp_ws_conn_set_compress_min().
 *
 * @param conn The connection.
 * @param type Text or binary.
 * @param data The message; may be NULL if @p len is 0.
 * @param len Its length, at most GHTTP_WsLimits::max_message_bytes.
 * @return GHTTP_OK; GHTTP_ERR_INVALID for a text message that is not UTF-8, a
 *   closing or failed connection, a fragmented message in progress or a NULL
 *   argument; GHTTP_ERR_LIMIT if the message or the queue would exceed its
 *   limit (nothing is queued); GHTTP_ERR_IO if the kernel generator failed;
 *   GHTTP_ERR_OOM, after which the connection is failed unless nothing had
 *   been done yet.
 */
GHTTP_API GHTTP_Result ghttp_ws_conn_send_message(GHTTP_WsConn * conn,
    GHTTP_WsMessageType type, const void * data, size_t len);

/**
 * Send part of a message as one frame. The first call of a message names its
 * type and the later ones must repeat it; the call with @p fin set ends the
 * message. Between fragments only control frames may be sent. A message sent
 * this way is compressed when permessage-deflate was agreed.
 *
 * Errors as ghttp_ws_conn_send_message().
 */
GHTTP_API GHTTP_Result ghttp_ws_conn_send_fragment(GHTTP_WsConn * conn,
    GHTTP_WsMessageType type, const void * data, size_t len, int fin);

/** Send a Ping with up to 125 octets of payload. The caller decides when; this codec has no keepalive. */
GHTTP_API GHTTP_Result ghttp_ws_conn_send_ping(
    GHTTP_WsConn * conn, const void * data, size_t len);

/** Send an unsolicited Pong, up to 125 octets. A Pong for a received Ping is queued by the codec itself. */
GHTTP_API GHTTP_Result ghttp_ws_conn_send_pong(
    GHTTP_WsConn * conn, const void * data, size_t len);

/**
 * Start the closing handshake (section 7.1.2). Once only.
 *
 * @param conn The connection.
 * @param code A code from ghttp_ws_close_code_is_valid(), or 0 to send a Close
 *   with no body (then @p reason must be empty).
 * @param reason UTF-8, at most 123 octets; may be NULL if @p reason_len is 0.
 * @param reason_len Its length.
 * @return GHTTP_OK; GHTTP_ERR_INVALID for a bad code, a reason that is too
 *   long or not UTF-8, or a connection that has sent a Close already or has
 *   failed; GHTTP_ERR_LIMIT; GHTTP_ERR_IO; GHTTP_ERR_OOM.
 */
GHTTP_API GHTTP_Result ghttp_ws_conn_close(GHTTP_WsConn * conn, uint16_t code,
    const void * reason, size_t reason_len);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHTTP_WS_CONN_H
