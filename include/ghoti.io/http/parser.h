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
 * The incremental HTTP/1.1 parser (RFC 9112).
 *
 * The caller owns the I/O. It reads whatever bytes arrive, in pieces of any
 * size, and hands them to @ref ghttp_parser_feed; the parser reports one
 * event at a time. The events, and the head, headers, body bytes and trailers
 * behind them, are the same however the input is split. A parser reads one
 * direction of one connection: a request parser for the server side, a
 * response parser for the client side, one message after another.
 *
 * @code
 * size_t off = 0;
 * do {
 *   size_t used;
 *   GHTTP_Event ev;
 *   GHTTP_Result r = ghttp_parser_feed(p, buf + off, n - off, &used, &ev);
 *   if (r != GHTTP_OK) { ... close the connection ... }
 *   off += used;
 *   switch (ev) { ... }
 * } while (ev != GHTTP_EVENT_NEED_MORE);
 * @endcode
 *
 * Framing follows RFC 9112 section 6: Content-Length, chunked with trailers,
 * and, for a response, a body that runs to the end of the connection. Messages
 * with an ambiguous length are refused and never guessed at. Section "which
 * rules are enforced" of documentation/rfc9112.md lists what is and is not
 * checked.
 */

#ifndef GHOTI_IO_GHTTP_PARSER_H
#define GHOTI_IO_GHTTP_PARSER_H

#include <ghoti.io/http/core.h>
#include <ghoti.io/http/headers.h>
#include <ghoti.io/http/macros.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief An incremental parser. Opaque. */
typedef struct GHTTP_Parser GHTTP_Parser;

/** @brief Which direction a parser reads. */
typedef enum {
  GHTTP_PARSE_REQUEST,  ///< Requests: the server side of a connection.
  GHTTP_PARSE_RESPONSE  ///< Responses: the client side of a connection.
} GHTTP_ParserKind;

/** @brief What one call to @ref ghttp_parser_feed found. */
typedef enum {
  /** The input is used up and nothing is pending; supply more bytes. */
  GHTTP_EVENT_NEED_MORE = 0,
  /**
   * A message head is complete. Read it with @ref ghttp_parser_request or
   * @ref ghttp_parser_response, and the framing with
   * @ref ghttp_parser_framing.
   */
  GHTTP_EVENT_HEAD,
  /** Body bytes are available from @ref ghttp_parser_body. */
  GHTTP_EVENT_BODY,
  /**
   * The message is complete, trailers included (@ref ghttp_parser_trailers).
   * Whatever follows in the input is the next message.
   */
  GHTTP_EVENT_END
} GHTTP_Event;

/** @brief How the length of the current message body is determined. */
typedef enum {
  GHTTP_FRAMING_NONE,    ///< No body: a request without a length, HEAD, 1xx, 204, 304.
  GHTTP_FRAMING_LENGTH,  ///< Content-Length.
  GHTTP_FRAMING_CHUNKED, ///< Transfer-Encoding ending in chunked.
  GHTTP_FRAMING_CLOSE    ///< A response body that ends when the connection does.
} GHTTP_Framing;

/**
 * @brief What the current message asks for beyond HTTP/1.1 messaging.
 *
 * Only reported. The parser does not perform an upgrade or a tunnel. On the
 * request side it keeps parsing HTTP after a CONNECT or Upgrade request: the
 * caller must stop feeding HTTP at that point if it accepts the upgrade. Only a
 * response (101, or 2xx to CONNECT) ends the parser's reading.
 */
typedef enum {
  GHTTP_UPGRADE_NONE,    ///< An ordinary message.
  GHTTP_UPGRADE_CONNECT, ///< A CONNECT request, or a 2xx response to one.
  GHTTP_UPGRADE_UPGRADE  ///< A request offering Upgrade, or a 101 response.
} GHTTP_Upgrade;

/**
 * @brief Where in the message a @ref GHTTP_ERR_LIMIT from the parser was found.
 *
 * The part is the one the refused byte belongs to, so a server can answer each
 * with the status RFC 9112 and RFC 9110 call for: a request-target longer than
 * the server will parse is 414 (RFC 9112 section 3, a MUST), a method longer
 * than any it implements 501 (section 3, a SHOULD), an oversized header section
 * a 4xx such as 431 (RFC 9110 section 5.4, RFC 6585 section 5), a body larger
 * than it will take 413 (RFC 9110 section 15.5.14), and chunk extensions over
 * its bound "an appropriate 4xx" (RFC 9112 section 7.1.1). The parser decides
 * none of those statuses; it says where.
 *
 * A delimiter counts with the element it ends: the space after the method is
 * the method's, the space after the target is the target's, and the CRLF that
 * ends the request line is the element before it. So a method that alone fills
 * the line is reported as the method however long the target would have been.
 */
typedef enum {
  /** No limit was exceeded: the parser has not failed, or failed otherwise. */
  GHTTP_LIMIT_PART_NONE = 0,
  /** The request line's method, and the first space, which ends it. */
  GHTTP_LIMIT_PART_METHOD,
  /**
   * The request line's request-target: everything after the first space up
   * to and including the space that follows a target byte, so extra spaces
   * before the target are the target's.
   */
  GHTTP_LIMIT_PART_TARGET,
  /**
   * The rest of a start line: a request line's version and its CRLF, the empty
   * lines a server skips before a request line (RFC 9112 section 2.2), all of
   * a request line that begins with a space (it has no method), or any part
   * of a status line.
   */
  GHTTP_LIMIT_PART_START_LINE,
  /** The header section: a field line, the field count, or its final CRLF. */
  GHTTP_LIMIT_PART_FIELD_SECTION,
  /**
   * The body: a Content-Length over the cap (refused at the head, before any
   * of it is read), a chunk that would carry the body past the cap, a body
   * that runs to the end of the connection past it, or a Content-Length or
   * chunk size too large for 64 bits (past every cap). A Content-Length that
   * frames no body (a response to HEAD, a 1xx, 204, 304) is no limit.
   */
  GHTTP_LIMIT_PART_BODY,
  /**
   * A chunk-size line's size: too many digits for the line, or a size within
   * the body cap but over @ref GHTTP_Limits::max_chunk_size. The `;` that ends
   * the size is the size's.
   */
  GHTTP_LIMIT_PART_CHUNK_SIZE,
  /** A chunk-size line's extensions (RFC 9112 section 7.1.1). */
  GHTTP_LIMIT_PART_CHUNK_EXTENSION,
  /** The trailer section: a field line, the field count, or its final CRLF. */
  GHTTP_LIMIT_PART_TRAILER_SECTION
} GHTTP_LimitPart;

/**
 * @brief Which @ref GHTTP_Limits field a @ref GHTTP_ERR_LIMIT exceeded.
 *
 * Named after the member. A Content-Length or a chunk size too large for 64
 * bits has no member of its own; it is past every cap, the body's included,
 * and is reported as @ref GHTTP_LIMIT_MAX_BODY_BYTES.
 */
typedef enum {
  GHTTP_LIMIT_NONE = 0,              ///< No limit was exceeded.
  GHTTP_LIMIT_MAX_HEAD_BYTES,        ///< GHTTP_Limits::max_head_bytes.
  GHTTP_LIMIT_MAX_LINE_LENGTH,       ///< GHTTP_Limits::max_line_length.
  GHTTP_LIMIT_MAX_HEADER_COUNT,      ///< GHTTP_Limits::max_header_count.
  GHTTP_LIMIT_MAX_TRAILER_BYTES,     ///< GHTTP_Limits::max_trailer_bytes.
  GHTTP_LIMIT_MAX_TRAILER_COUNT,     ///< GHTTP_Limits::max_trailer_count.
  GHTTP_LIMIT_MAX_BODY_BYTES,        ///< GHTTP_Limits::max_body_bytes.
  GHTTP_LIMIT_MAX_CHUNK_SIZE         ///< GHTTP_Limits::max_chunk_size.
} GHTTP_LimitCap;

/**
 * @brief Create a parser.
 *
 * @param kind Requests or responses.
 * @param limits The caps, copied; NULL means @ref ghttp_limits_default.
 * @param allocator The allocator to use, or NULL for the default. It must
 *   outlive the parser.
 * @param[out] out Receives the parser, written only on success.
 * @return GHTTP_OK, GHTTP_ERR_INVALID for a NULL @p out or an unknown kind,
 *   GHTTP_ERR_OOM.
 */
GHTTP_API GHTTP_Result ghttp_parser_create(GHTTP_ParserKind kind,
    const GHTTP_Limits * limits, const GHTTP_Allocator * allocator,
    GHTTP_Parser ** out);

/**
 * @brief Free a parser and everything it holds. NULL is ignored.
 *
 * A parser keeps its head buffer's capacity (bounded by the limits) from one
 * message to the next until it is destroyed.
 */
GHTTP_API void ghttp_parser_destroy(GHTTP_Parser * parser);

/**
 * @brief Tell a response parser which request the next response answers.
 *
 * The method applies to the next final response only and is forgotten when it
 * ends (interim 1xx responses do not clear it), so a pipelined HEAD or CONNECT
 * needs this call before each response it applies to.
 *
 * A response to HEAD has no body whatever its headers say, and a 2xx response
 * to CONNECT is the start of a tunnel. The framing of a response is decided
 * when its head completes, so call this after the previous message's
 * @ref GHTTP_EVENT_END and before the next head's last byte is fed. The
 * method applies until a final (non-1xx) response ends and then is forgotten:
 * a parser that is never told treats every response as one to a GET.
 *
 * @param parser A response parser.
 * @param method The request method, NUL-terminated.
 * @return GHTTP_OK, GHTTP_ERR_INVALID for a NULL argument or a request parser.
 */
GHTTP_API GHTTP_Result ghttp_parser_expect_response_to(
    GHTTP_Parser * parser, const char * method);

/**
 * @brief Feed bytes and receive at most one event.
 *
 * The parser uses some prefix of the input and stops at the first event.
 * Keep calling with the unused remainder until @ref GHTTP_EVENT_NEED_MORE:
 * a head, some body bytes or the end of a message each ask for another call
 * even when the input is used up. Bytes after a message's end are left for
 * the next call, which begins the next message.
 *
 * Any error other than GHTTP_ERR_INVALID is permanent: the stream is not
 * recoverable, every later call returns the same error, and the connection
 * should be closed. After an error `*consumed` and `*event` are not written.
 * After a response that starts a tunnel or an upgrade
 * (@ref ghttp_parser_upgrade at its head: a 101, or a 2xx to CONNECT) the
 * parser reads nothing more: this returns GHTTP_EVENT_NEED_MORE having used
 * nothing, and the bytes it did not use belong to the other protocol.
 *
 * @param parser The parser.
 * @param data The bytes; may be NULL when @p len is zero.
 * @param len How many.
 * @param[out] consumed Receives how many bytes were used.
 * @param[out] event Receives the event.
 * @return GHTTP_OK; GHTTP_ERR_CORRUPT for bytes RFC 9112 forbids or this
 *   library refuses to guess at; GHTTP_ERR_LIMIT for a cap exceeded, which
 *   cap and where given by @ref ghttp_parser_limit_part and
 *   @ref ghttp_parser_limit_cap; GHTTP_ERR_UNSUPPORTED for an HTTP version other than 1.0 and 1.1;
 *   GHTTP_ERR_OOM; GHTTP_ERR_INVALID for a NULL argument.
 */
GHTTP_API GHTTP_Result ghttp_parser_feed(GHTTP_Parser * parser,
    const void * data, size_t len, size_t * consumed, GHTTP_Event * event);

/**
 * @brief Tell the parser the peer closed its end of the stream.
 *
 * A response body with @ref GHTTP_FRAMING_CLOSE ends here: @p event is
 * @ref GHTTP_EVENT_END. Between messages the end of input is clean and
 * @p event is @ref GHTTP_EVENT_NEED_MORE. Anywhere else the message was cut
 * short and this returns GHTTP_ERR_CORRUPT: a truncated body is never
 * reported as a complete one.
 *
 * @param parser The parser.
 * @param[out] event Receives the event.
 * @return GHTTP_OK, GHTTP_ERR_CORRUPT, a stored earlier error,
 *   GHTTP_ERR_INVALID for a NULL argument.
 */
GHTTP_API GHTTP_Result ghttp_parser_finish(
    GHTTP_Parser * parser, GHTTP_Event * event);

/**
 * @brief The request head, after @ref GHTTP_EVENT_HEAD.
 *
 * Valid until the next head is parsed or the parser is destroyed. NULL for a
 * response parser or before the first head.
 */
GHTTP_API const GHTTP_Request * ghttp_parser_request(const GHTTP_Parser * parser);

/** @brief The response head; see @ref ghttp_parser_request. */
GHTTP_API const GHTTP_Response * ghttp_parser_response(
    const GHTTP_Parser * parser);

/**
 * @brief The body bytes of the last @ref GHTTP_EVENT_BODY.
 *
 * They point into the buffer given to the call that reported them, are
 * already free of chunk framing, and are valid until the next call.
 */
GHTTP_API void ghttp_parser_body(
    const GHTTP_Parser * parser, const void ** data, size_t * len);

/**
 * @brief The trailer fields, after @ref GHTTP_EVENT_END of a chunked body.
 *
 * Empty for any other message. Valid until the next message's head.
 */
GHTTP_API const GHTTP_Headers * ghttp_parser_trailers(
    const GHTTP_Parser * parser);

/** @brief How the current message's body is framed. */
GHTTP_API GHTTP_Framing ghttp_parser_framing(const GHTTP_Parser * parser);

/** @brief Whether the current message is a CONNECT or upgrade. */
GHTTP_API GHTTP_Upgrade ghttp_parser_upgrade(const GHTTP_Parser * parser);

/**
 * @brief Where the input broke a limit, once @ref ghttp_parser_feed has
 * returned GHTTP_ERR_LIMIT.
 *
 * Decided by the byte that broke it, so it is the same however the input was
 * split, and it stays as long as the error does (for the parser's life).
 *
 * @param parser The parser; NULL gives @ref GHTTP_LIMIT_PART_NONE.
 * @return The part, or @ref GHTTP_LIMIT_PART_NONE when the parser has not
 *   failed with GHTTP_ERR_LIMIT (it has not failed, or failed with another
 *   error).
 */
GHTTP_API GHTTP_LimitPart ghttp_parser_limit_part(const GHTTP_Parser * parser);

/**
 * @brief Which cap the input broke, once @ref ghttp_parser_feed has returned
 * GHTTP_ERR_LIMIT; see @ref ghttp_parser_limit_part.
 *
 * @param parser The parser; NULL gives @ref GHTTP_LIMIT_NONE.
 * @return The cap, or @ref GHTTP_LIMIT_NONE when the parser has not failed
 *   with GHTTP_ERR_LIMIT.
 */
GHTTP_API GHTTP_LimitCap ghttp_parser_limit_cap(const GHTTP_Parser * parser);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHTTP_PARSER_H
