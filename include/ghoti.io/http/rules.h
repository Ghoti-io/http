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
 * @file rules.h
 *
 * The rules a sender of messages follows whatever the version: which fields can
 * be sent, which may be sent after the content, whether a response has content,
 * and whether as much was sent as the head declared.
 *
 * Nothing here allocates or keeps state of its own. The functions are for a
 * caller that builds messages out of what an application gives it, such as a
 * server or a client: each refuses something that would make the peer read a
 * different message from the one meant.
 */

#ifndef GHOTI_IO_GHTTP_RULES_H
#define GHOTI_IO_GHTTP_RULES_H

#include <ghoti.io/http/core.h>
#include <ghoti.io/http/macros.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Whether a field can be sent without changing the message around it.
 *
 * The name is a token (RFC 9110 section 5.1) and the value has no control
 * character but the tab (section 5.5), so neither can end its line early.
 * Octets of 0x80 and above are allowed in a value.
 *
 * @param name The name; it needs no NUL.
 * @param name_len Its length.
 * @param value The value; NULL only when @p value_len is 0.
 * @param value_len Its length.
 * @return Whether it can; false for a NULL or empty name.
 */
GHTTP_API bool ghttp_field_is_sendable(const char * name, size_t name_len,
    const char * value, size_t value_len);

/**
 * @brief Whether a field may be sent in a trailer section (RFC 9110 section
 *        6.5.1).
 *
 * Refused is what has to be known before the content is read:
 * - framing and the connection: `Content-Length`, `Transfer-Encoding`, `TE`,
 *   `Trailer`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `Upgrade`;
 * - routing: `Host`;
 * - request modifiers: `Expect`, `Max-Forwards`, `Range` and the `If-*`
 *   preconditions;
 * - authentication and state: `Authorization`, `Proxy-Authorization`,
 *   `WWW-Authenticate`, `Proxy-Authenticate`, `Authentication-Info`,
 *   `Proxy-Authentication-Info`, `Cookie`, `Set-Cookie`;
 * - response controls: `Age`, `Cache-Control`, `Expires`, `Pragma`, `Date`,
 *   `Location`, `Retry-After`, `Vary`, `Strict-Transport-Security`;
 * - the format of the content: `Content-Type`, `Content-Encoding`,
 *   `Content-Language`, `Content-Location`, `Content-Range`.
 *
 * Any other field may be sent only when its own definition allows it, which the
 * caller has to know.
 *
 * @param name The name, in any case; it needs no NUL.
 * @param name_len Its length.
 * @return Whether it is none of these; false for a NULL or empty name.
 */
GHTTP_API bool ghttp_field_may_be_trailer(const char * name, size_t name_len);

/** @brief Whether a response has content, and how it ends. */
typedef enum GHTTP_ContentRule {
  /**
   * None, whatever the fields say: a response to HEAD, a 1xx, a 204 or a 304.
   */
  GHTTP_CONTENT_NONE = 1,
  /**
   * A 2xx to CONNECT: what follows is a tunnel, and the head has neither
   * `Transfer-Encoding` nor `Content-Length` (RFC 9110 section 9.3.6).
   */
  GHTTP_CONTENT_TUNNEL,
  /** Content, which may be empty, with an end the framing gives. */
  GHTTP_CONTENT_FRAMED
} GHTTP_ContentRule;

/**
 * @brief Whether a response has content (RFC 9110 section 6.4.1, RFC 9112
 *        section 6.3).
 *
 * @param method The method of the request it answers. Case matters (section
 *        9.1). NULL only when @p method_len is 0.
 * @param method_len Its length.
 * @param status The response's status.
 * @param[out] out_rule The rule, written only on success.
 * @return GHTTP_OK, or GHTTP_ERR_INVALID for a NULL argument or a status outside
 *   100 to 599.
 */
GHTTP_API GHTTP_Result ghttp_response_content_rule(const char * method,
    size_t method_len, int status, GHTTP_ContentRule * out_rule);

/**
 * @brief The content sent so far against the length the head declared.
 *
 * A message whose content is not as long as declared must not end as a complete
 * one (RFC 9110 section 8.6). Set up by ghttp_sent_length_start(); the members
 * are only to be read.
 */
typedef struct GHTTP_SentLength {
  GHTTP_ContentRule rule; ///< Whether content follows the head.
  bool declared;          ///< The head declared a length.
  uint64_t length;        ///< The declared length; 0 when there is none.
  uint64_t sent;          ///< Octets of content so far.
} GHTTP_SentLength;

/**
 * @brief Start counting the content of a message.
 *
 * @param[out] out_count The count, written only on success.
 * @param rule From ghttp_response_content_rule(), or ::GHTTP_CONTENT_FRAMED for a
 *        request.
 * @param declared Whether the head declares a length. A response to HEAD or a
 *        304 may: it is the length of content that is not sent.
 * @param length The declared length; not read without @p declared.
 * @return GHTTP_OK, or GHTTP_ERR_INVALID for a NULL @p out_count, a rule outside
 *   the enumeration, or a length declared for a tunnel.
 */
GHTTP_API GHTTP_Result ghttp_sent_length_start(GHTTP_SentLength * out_count,
    GHTTP_ContentRule rule, bool declared, uint64_t length);

/**
 * @brief Count content that is about to be sent.
 *
 * @param count The count.
 * @param n How many octets.
 * @return GHTTP_OK, or GHTTP_ERR_INVALID for a NULL @p count, content where there
 *   is none, or more than was declared. The count is unchanged on failure.
 */
GHTTP_API GHTTP_Result ghttp_sent_length_add(
    GHTTP_SentLength * count, size_t n);

/**
 * @brief Check the count where the content ends.
 *
 * @param count The count.
 * @return GHTTP_OK, or GHTTP_ERR_INVALID for a NULL @p count or when less was sent
 *   than was declared.
 */
GHTTP_API GHTTP_Result ghttp_sent_length_end(const GHTTP_SentLength * count);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHTTP_RULES_H
