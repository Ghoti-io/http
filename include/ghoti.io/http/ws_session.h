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
 * A WebSocket session: one connection (ws_conn.h) with what an endpoint needs
 * around it, for a server and for a client. It does no I/O and has no clock: a
 * *carrier* hands it the octets the peer sent and the time, and takes the octets
 * to write.
 *
 * To the frames, the closing handshake, UTF-8 and permessage-deflate of the
 * connection it adds delivery at the application's pace, sending within a bound,
 * and the clocks that keep a peer from holding a connection for nothing.
 *
 * **Pacing.** The session decodes one delivery and holds it. While one is held it
 * reads nothing more (ghttp_ws_session_wants_read() is 0), so a carrier that then
 * gives it nothing stops reading its socket, or returning window. The clocks of a
 * peer that the application does not let speak (ping, idle, a frame in
 * progress) stand still, and begin again when the delivery is taken.
 *
 * **The end.** ghttp_ws_session_phase() tells it. The closing handshake is
 * complete, or the codec failed and its Close is written
 * (::GHTTP_WS_SESSION_DONE: write the output, then close the transport); or the
 * peer or a clock ended it with no Close to wait for
 * (::GHTTP_WS_SESSION_ABORTED: close the transport at once). Either way exactly one
 * ::GHTTP_WS_DELIVERY_CLOSE is delivered, the last.
 *
 * **A client** that has a transport of its own goes by
 * ::GHTTP_WS_SESSION_LINGERING before it is done: after the closing handshake the
 * server closes the transport first (RFC 6455 section 7.1.1), so that it and not
 * the client keeps the connection's remains. The carrier goes on reading, drops
 * what comes, and says when the input ended.
 *
 * The time is in milliseconds from any fixed starting point, and never goes back.
 *
 * References: RFC 6455 sections 5.4, 5.5 and 7; RFC 7692.
 */

#ifndef GHOTI_IO_GHTTP_WS_SESSION_H
#define GHOTI_IO_GHTTP_WS_SESSION_H

#include <ghoti.io/http/macros.h>

#include <ghoti.io/http/allocator.h>
#include <ghoti.io/http/core.h>
#include <ghoti.io/http/ws_conn.h>
#include <ghoti.io/http/ws_frame.h>
#include <ghoti.io/http/ws_handshake.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The largest frame the session makes of the data it is given. */
#define GHTTP_WS_SESSION_QUANTUM_MAX ((size_t)65536)
/** The least GHTTP_WsSessionConfig::part_bytes: a character is up to four octets. */
#define GHTTP_WS_SESSION_PART_MIN ((size_t)4)
/** No clock runs. */
#define GHTTP_NO_DEADLINE UINT64_MAX

#define GHTTP_WS_SESSION_DEFAULT_MESSAGE_BYTES ((uint64_t)1 << 20) ///< 1 MiB.
#define GHTTP_WS_SESSION_DEFAULT_OUTPUT_BYTES ((size_t)64 << 10)   ///< 64 KiB.
#define GHTTP_WS_SESSION_DEFAULT_COMPRESS_MIN ((size_t)128)        ///< 128 octets.
#define GHTTP_WS_SESSION_DEFAULT_PING_MS 30000u                    ///< 30 s.
#define GHTTP_WS_SESSION_DEFAULT_IDLE_MS 120000u                   ///< 120 s.
#define GHTTP_WS_SESSION_DEFAULT_CLOSE_MS 5000u                    ///< 5 s.

/** The pace a transfer is held to (rate.h). */
typedef struct GHTTP_WsPace {
  uint32_t stall_ms;             ///< The longest without any progress; not 0.
  uint32_t grace_ms;             ///< How long from its start the floor does not apply.
  uint32_t window_ms;            ///< What the floor is judged over; not 0.
  uint32_t min_bytes_per_second; ///< The floor; 0 for none.
} GHTTP_WsPace;

/** What happened to a session that its owner may count or log. */
typedef enum GHTTP_WsSessionReport {
  GHTTP_WS_REPORT_PING,          ///< A Ping was due. It ends nothing.
  GHTTP_WS_REPORT_IDLE,          ///< The peer sent nothing for `idle_ms`.
  GHTTP_WS_REPORT_SLOW_FRAME,    ///< A frame of the peer's fell behind `frame_pace`.
  GHTTP_WS_REPORT_SLOW_WRITE,    ///< The peer took the output slower than `write_pace`.
  GHTTP_WS_REPORT_NO_CLOSE,      ///< The peer did not answer a Close within `close_ms`.
  GHTTP_WS_REPORT_STOPPED,       ///< The time of ghttp_ws_session_shutdown() ran out.
  GHTTP_WS_REPORT_TOO_BIG,       ///< A frame or message over its limit: closed with 1009.
  GHTTP_WS_REPORT_TOO_MANY,      ///< More control frames or replies than allowed: 1008.
  GHTTP_WS_REPORT_PROTOCOL,      ///< The peer broke the protocol.
  GHTTP_WS_REPORT_OUT_OF_MEMORY, ///< An allocation failed.
  GHTTP_WS_REPORT_INTERNAL,      ///< The codec failed for another reason of its own.
  GHTTP_WS_REPORT_PEER_ENDED     ///< The transport ended with no closing handshake.
} GHTTP_WsSessionReport;

/**
 * Told of each report when it happens, before the phase changes. It must not call the
 * session.
 *
 * @param detail With ::GHTTP_WS_REPORT_STOPPED what ghttp_ws_session_shutdown() was
 *   given; with ::GHTTP_WS_REPORT_TOO_BIG the ::GHTTP_WsSizeLimit; else 0.
 */
typedef void (*GHTTP_WsSessionReportFn)(
    void * ctx, GHTTP_WsSessionReport what, int detail);

/** What a session is made of. Initialise with ghttp_ws_session_config_default(). */
typedef struct GHTTP_WsSessionConfig {
  size_t size; ///< sizeof(GHTTP_WsSessionConfig); set by _default().
  GHTTP_WsRole role; ///< Which end this is; a server by default.
  /** Every allocation goes through it, the compressor's too; NULL for the default. */
  const GHTTP_Allocator * allocator;
  const GHTTP_WsNegotiated * negotiated; ///< What the handshake agreed; NULL for no extension.
  /**
   * The connection's limits, 1 MiB for a frame and for a message by default. The
   * handshake's are not read, and `max_buffered_bytes` follows from
   * ::GHTTP_WsSessionConfig::output_max_bytes. No limit that is read may be 0, but for
   * `max_expansion_ratio`. The message limit holds for what is sent too.
   */
  GHTTP_WsLimits limits;
  /** Deliver a message in parts of at most this many octets, at least
   *  ::GHTTP_WS_SESSION_PART_MIN; 0 for whole messages. A frame's limit caps it. */
  size_t part_bytes;
  size_t compress_min_bytes; ///< Messages shorter than this are sent uncompressed.
  /** What ghttp_ws_session_send() may leave queued; the peer's replies and one frame may
   *  come on top. */
  size_t output_max_bytes;
  /**
   * The transport is this session's alone (HTTP/1.1), and not a stream of a shared one
   * (HTTP/2). `write_pace` then applies to the output here, and a client lingers for the
   * server to close.
   */
  int owns_transport;
  /** From the peer's last frame, and from one Ping, to the next; 0 for none. */
  uint32_t ping_ms;
  uint32_t idle_ms;  ///< The longest without a frame of the peer's, Pongs too; 0 for ever.
  /** From this end's Close to the peer's, and how long a client lingers; not 0. */
  uint32_t close_ms;
  GHTTP_WsPace frame_pace; ///< Of a frame being received.
  GHTTP_WsPace write_pace; ///< Of the output; read only with `owns_transport`.
  GHTTP_WsRandomFn random; ///< See ghttp_ws_conn_set_random(); NULL for the default.
  void * random_ctx;
  GHTTP_WsSessionReportFn report; ///< Told what happens; NULL for nobody.
  void * report_ctx;
  uint64_t reserved[4];
} GHTTP_WsSessionConfig;

/**
 * A server's config with the limits and times above, no compression below 128 octets,
 * and for both paces a stall of 30 s and a floor of 1,024 octets a second over each 10 s,
 * after a grace of 10 s.
 */
GHTTP_API void ghttp_ws_session_config_default(GHTTP_WsSessionConfig * config);

/** How far a session is through ending. */
typedef enum GHTTP_WsSessionPhase {
  GHTTP_WS_SESSION_OPEN,      ///< Neither end has sent a Close.
  GHTTP_WS_SESSION_CLOSING,   ///< One Close has gone and the other is awaited.
  GHTTP_WS_SESSION_LINGERING, ///< A client: over; write the output and await the peer's end.
  GHTTP_WS_SESSION_DONE,      ///< Over: write the output, then close the transport.
  GHTTP_WS_SESSION_ABORTED    ///< Over: close the transport now; nothing more is written.
} GHTTP_WsSessionPhase;

/** What a delivery is. */
typedef enum GHTTP_WsDeliveryType {
  GHTTP_WS_DELIVERY_NONE,
  GHTTP_WS_DELIVERY_MESSAGE, ///< A message, or a part of one.
  GHTTP_WS_DELIVERY_CLOSE    ///< The end of the WebSocket; the last delivery.
} GHTTP_WsDeliveryType;

/** One delivery. */
typedef struct GHTTP_WsDelivery {
  size_t size; ///< sizeof(GHTTP_WsDelivery) as the library wrote it.
  GHTTP_WsDeliveryType type;
  int binary; ///< MESSAGE: binary, else text (valid UTF-8).
  /** MESSAGE: the message or the part, whole characters of a text; CLOSE: the reason. */
  const uint8_t * data;
  size_t len;
  int more;           ///< MESSAGE: a part, and more of the message follows.
  uint32_t fragments; ///< MESSAGE, last or only part: the frames it arrived in.
  int compressed;     ///< MESSAGE: it arrived compressed.
  /** CLOSE: the peer's code (1005 when it gave none), or what ended it, such as 1006. */
  uint16_t code;
  int clean; ///< CLOSE: both Close frames were exchanged.
  uint64_t reserved[2];
} GHTTP_WsDelivery;

/** A session. Opaque. */
typedef struct GHTTP_WsSession GHTTP_WsSession;

/**
 * Make a session, open, at @p now_ms.
 *
 * @param config What it is made of. Copied; what it points to need last only for the call,
 *   but for the allocator and the two contexts.
 * @return GHTTP_OK; GHTTP_ERR_INVALID for a NULL argument or settings that cannot work;
 *   GHTTP_ERR_OOM.
 */
GHTTP_API GHTTP_Result ghttp_ws_session_create(
    const GHTTP_WsSessionConfig * config, uint64_t now_ms, GHTTP_WsSession ** out);

/** Free it. NULL is ignored. */
GHTTP_API void ghttp_ws_session_destroy(GHTTP_WsSession * session);

/**
 * Give it octets from the peer.
 *
 * It uses a prefix, at most as far as one delivery: offer the rest again once that has been
 * taken and ghttp_ws_session_wants_read() says so. This never fails for what the
 * peer sent. A protocol error ends the session, and the rest is not used.
 *
 * @param[out] consumed Octets used; written on every return.
 * @return GHTTP_OK; GHTTP_ERR_INVALID for a NULL argument.
 */
GHTTP_API GHTTP_Result ghttp_ws_session_feed(GHTTP_WsSession * session, uint64_t now_ms,
    const uint8_t * data, size_t len, size_t * consumed);

/** 1 when it should be offered octets. */
GHTTP_API int ghttp_ws_session_wants_read(const GHTTP_WsSession * session);

/**
 * 1 when a delivery may be ready with no further octet: call ghttp_ws_session_feed()
 * with none. So it is for the next part of a message in hand; there is no other sign
 * of it.
 */
GHTTP_API int ghttp_ws_session_pending(const GHTTP_WsSession * session);

/** 1 when ghttp_ws_session_take() has something to give. */
GHTTP_API int ghttp_ws_session_has_delivery(const GHTTP_WsSession * session);

/**
 * Take the next delivery: the held message or part, or, once the session has ended and
 * nothing is held, the CLOSE.
 *
 * Reading, and the clocks that stood still, go on from @p now_ms. The data is valid
 * until the next call that takes or feeds.
 *
 * @return 1 with @p delivery filled, or 0 with one of type NONE.
 */
GHTTP_API int ghttp_ws_session_take(
    GHTTP_WsSession * session, uint64_t now_ms, GHTTP_WsDelivery * delivery);

/**
 * The message just taken is with a reader that has not returned: decode no further until
 * ghttp_ws_session_release().
 *
 * What the reader sends then goes ahead of anything the peer's next frames bring about,
 * a failure or a Close among them. The peer's clocks wait, as while a delivery is
 * held. This end's Close lifts the hold, since the peer's answer has to be read.
 */
GHTTP_API void ghttp_ws_session_hold(GHTTP_WsSession * session);

/** Whether the peer's clocks stand still on an open session: a delivery is held, or its
 *  reader has not returned. */
GHTTP_API int ghttp_ws_session_waiting(const GHTTP_WsSession * session);

/** The reader has returned: reading goes on. */
GHTTP_API void ghttp_ws_session_release(GHTTP_WsSession * session, uint64_t now_ms);

/** The octets to write, and how many. Valid until the next call. None once aborted. */
GHTTP_API const uint8_t * ghttp_ws_session_output(
    const GHTTP_WsSession * session, size_t * len);

/** The octets queued and not yet written; 0 once aborted. */
GHTTP_API size_t ghttp_ws_session_output_size(const GHTTP_WsSession * session);

/** The first @p n octets of the output were written. */
GHTTP_API GHTTP_Result ghttp_ws_session_output_consume(
    GHTTP_WsSession * session, uint64_t now_ms, size_t n);

/**
 * Send data of a message.
 *
 * The data is cut into frames of at most the frame limit or
 * ::GHTTP_WS_SESSION_QUANTUM_MAX, each taken only while less than `output_max_bytes` is
 * queued. So a send never fails for want of room: it takes what fits, and the rest, with
 * the same @p end, is offered again once ghttp_ws_session_room() says so. A message is
 * one or several calls, the last with @p end, all of the same kind.
 *
 * @param binary Binary, else text (UTF-8, checked before anything is queued).
 * @param[out] accepted Octets taken; @p end applies only when all were.
 * @return GHTTP_OK; GHTTP_ERR_LIMIT when the message would pass its limit, with nothing
 *   queued; GHTTP_ERR_INVALID for text that is not UTF-8, a kind that changes within a
 *   message, or a session that has sent or answered a Close or has ended;
 *   GHTTP_ERR_IO when the random source failed; GHTTP_ERR_OOM.
 */
GHTTP_API GHTTP_Result ghttp_ws_session_send(GHTTP_WsSession * session, uint64_t now_ms,
    int binary, const uint8_t * data, size_t len, int end, size_t * accepted);

/** 1 when a send would take data. */
GHTTP_API int ghttp_ws_session_room(const GHTTP_WsSession * session);

/**
 * Send a Ping of up to 125 octets. Its Pong is not delivered.
 *
 * @return GHTTP_OK; GHTTP_ERR_LIMIT while there is no room for it; GHTTP_ERR_INVALID for
 *   more octets, or a session that has sent a Close or has ended; GHTTP_ERR_IO and
 *   GHTTP_ERR_OOM as for ghttp_ws_session_send().
 */
GHTTP_API GHTTP_Result ghttp_ws_session_ping(
    GHTTP_WsSession * session, uint64_t now_ms, const uint8_t * data, size_t len);

/**
 * Start the closing handshake: once, by a code that ghttp_ws_conn_close() allows or 0 for
 * none, and a UTF-8 reason of at most 123 octets.
 *
 * Messages of the peer's that come after it are read and dropped.
 */
GHTTP_API GHTTP_Result ghttp_ws_session_close(GHTTP_WsSession * session, uint64_t now_ms,
    uint16_t code, const uint8_t * reason, size_t reason_len);

/** 1 once its end is known: every call that sends is then refused. */
GHTTP_API int ghttp_ws_session_ended(const GHTTP_WsSession * session);

/** Run every clock that has run out by @p now_ms. */
GHTTP_API void ghttp_ws_session_tick(GHTTP_WsSession * session, uint64_t now_ms);

/** When the next clock runs out; ::GHTTP_NO_DEADLINE when none runs. */
GHTTP_API uint64_t ghttp_ws_session_next_deadline(const GHTTP_WsSession * session);

/**
 * This end is stopping: Close with 1001 now, and end by @p deadline_ms whatever the peer
 * does. A nearer deadline replaces one given before.
 *
 * @param why Given back with ::GHTTP_WS_REPORT_STOPPED if the deadline passes.
 */
GHTTP_API void ghttp_ws_session_shutdown(
    GHTTP_WsSession * session, uint64_t now_ms, uint64_t deadline_ms, int why);

/** The transport was reset, or is to be: ended, 1006. */
GHTTP_API void ghttp_ws_session_abort(GHTTP_WsSession * session, uint64_t now_ms);

/**
 * The peer ended its octets: that ends the session unless it has ended, and a client's
 * lingering.
 *
 * The session does not see octets that a carrier holds, and a Close among them would be
 * lost for a 1006. So this is called only once everything has been fed and
 * ghttp_ws_session_wants_read() is 1, or the phase is past
 * ::GHTTP_WS_SESSION_CLOSING. A delivery held then is still delivered, before the CLOSE.
 */
GHTTP_API void ghttp_ws_session_input_ended(GHTTP_WsSession * session, uint64_t now_ms);

/**
 * The peer ended its half of a transport whose other half stays usable (an HTTP/2
 * END_STREAM).
 *
 * Before the closing handshake is complete this is a 1006 end. What is queued for the
 * peer is still written, and the carrier then ends its own half (RFC 8441 section 5: the
 * orderly end of a stream is END_STREAM, a reset is for a failure).
 */
GHTTP_API void ghttp_ws_session_peer_half_closed(
    GHTTP_WsSession * session, uint64_t now_ms);

/** An allocation of the carrier's failed: Close 1011, the end. */
GHTTP_API void ghttp_ws_session_out_of_memory(GHTTP_WsSession * session, uint64_t now_ms);

/** How far it is through ending; ::GHTTP_WS_SESSION_ABORTED for NULL. */
GHTTP_API GHTTP_WsSessionPhase ghttp_ws_session_phase(const GHTTP_WsSession * session);

/**
 * The status code of its end: the peer's Close, or this end's where the peer sent none,
 * or 1006 when neither ended it.
 */
GHTTP_API uint16_t ghttp_ws_session_end_code(const GHTTP_WsSession * session);

/** Whether a frame of the peer's is part way through. */
GHTTP_API int ghttp_ws_session_in_frame(const GHTTP_WsSession * session);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHTTP_WS_SESSION_H
