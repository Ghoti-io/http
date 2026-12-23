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
 * The rules for sending that every version shares.
 *
 * Reference: RFC 9110 sections 5.1, 5.5, 6.4.1, 6.5.1, 8.6 and 9.3; RFC 9112
 * section 6.3.
 */

#include <ghoti.io/http/macros.h>

#include <ghoti.io/http/rules.h>

#include "http_internal.h"
#include <string.h>

bool ghttp_field_is_sendable(const char * name, size_t name_len,
    const char * value, size_t value_len) {
  if (name == NULL || (value == NULL && value_len != 0)) {
    return false;
  }
  return ghttp_is_token(name, name_len) && ghttp_is_field_text(value, value_len);
}

bool ghttp_field_may_be_trailer(const char * name, size_t name_len) {
  static const char * const refused[] = {
      // Framing and the connection (RFC 9112 sections 6 and 9).
      "content-length", "transfer-encoding", "te", "trailer", "connection",
      "keep-alive", "proxy-connection", "upgrade",
      // Routing (RFC 9110 section 7.2).
      "host",
      // Request modifiers: controls and preconditions (sections 10.1 and 13).
      "expect", "max-forwards", "range", "if-match", "if-none-match",
      "if-modified-since", "if-unmodified-since", "if-range",
      // Authentication (section 11).
      "authorization", "proxy-authorization", "www-authenticate",
      "proxy-authenticate", "authentication-info", "proxy-authentication-info",
      // State, in the header section by definition (RFC 6265 sections 4.1, 4.2).
      "cookie", "set-cookie",
      // Response controls (section 10.2; RFC 9111 section 5).
      "age", "cache-control", "expires", "pragma", "date", "location",
      "retry-after", "vary",
      // A policy for the whole response (RFC 6797 section 7.1).
      "strict-transport-security",
      // The format of the content (sections 8.3 to 8.7 and 14.4).
      "content-type", "content-encoding", "content-language",
      "content-location", "content-range"};
  if (name == NULL || name_len == 0) {
    return false;
  }
  for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
    if (ghttp_ieq(name, name_len, refused[i])) {
      return false;
    }
  }
  return true;
}

GHTTP_Result ghttp_response_content_rule(const char * method,
    size_t method_len, int status, GHTTP_ContentRule * out_rule) {
  if (out_rule == NULL || status < 100 || status > 599
      || (method == NULL && method_len != 0)) {
    return GHTTP_ERR_INVALID;
  }
  const bool head = method_len == 4 && memcmp(method, "HEAD", 4) == 0;
  const bool connect = method_len == 7 && memcmp(method, "CONNECT", 7) == 0;
  // RFC 9110 sections 15.2, 15.3.5, 15.4.5 and 9.3.2.
  if (status < 200 || status == 204 || status == 304 || head) {
    *out_rule = GHTTP_CONTENT_NONE;
  } else if (status < 300 && connect) {
    *out_rule = GHTTP_CONTENT_TUNNEL;
  } else {
    *out_rule = GHTTP_CONTENT_FRAMED;
  }
  return GHTTP_OK;
}

GHTTP_Result ghttp_sent_length_start(GHTTP_SentLength * out_count,
    GHTTP_ContentRule rule, bool declared, uint64_t length) {
  if (out_count == NULL) {
    return GHTTP_ERR_INVALID;
  }
  switch (rule) {
    case GHTTP_CONTENT_NONE:
    case GHTTP_CONTENT_FRAMED:
      break;
    case GHTTP_CONTENT_TUNNEL:
      // A 2xx to CONNECT has no Content-Length (RFC 9110 section 9.3.6).
      if (declared) {
        return GHTTP_ERR_INVALID;
      }
      break;
    default:
      return GHTTP_ERR_INVALID;
  }
  out_count->rule = rule;
  out_count->declared = declared;
  out_count->length = declared ? length : 0;
  out_count->sent = 0;
  return GHTTP_OK;
}

GHTTP_Result ghttp_sent_length_add(GHTTP_SentLength * count, size_t n) {
  if (count == NULL) {
    return GHTTP_ERR_INVALID;
  }
  if (n == 0) {
    return GHTTP_OK;
  }
  // The length of a response to HEAD, or of a 304, is that of content it does
  // not carry (RFC 9110 section 8.6), so none may follow.
  if (count->rule == GHTTP_CONTENT_NONE) {
    return GHTTP_ERR_INVALID;
  }
  const uint64_t most = count->declared ? count->length : UINT64_MAX;
  if ((uint64_t)n > most - count->sent) {
    return GHTTP_ERR_INVALID;
  }
  count->sent += (uint64_t)n;
  return GHTTP_OK;
}

GHTTP_Result ghttp_sent_length_end(const GHTTP_SentLength * count) {
  if (count == NULL) {
    return GHTTP_ERR_INVALID;
  }
  if (count->rule == GHTTP_CONTENT_FRAMED && count->declared
      && count->sent != count->length) {
    return GHTTP_ERR_INVALID;
  }
  return GHTTP_OK;
}
