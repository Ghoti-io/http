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
 * The authority of an HTTP message, `uri-host [ ":" port ]`: the value of a
 * Host field (RFC 9110 section 7.2) and the authority of an http or https URI
 * without the userinfo that RFC 9110 section 4.2.4 treats as an error.
 *
 * Reference: RFC 3986 section 3.2; RFC 9112 section 3.2.
 */

#include <ghoti.io/http/macros.h>
#include <ghoti.io/http/request.h>
#include "http_internal.h"
#include <string.h>

static bool is_digit(unsigned char c) {
  return c >= '0' && c <= '9';
}

static bool is_hexdig(unsigned char c) {
  return is_digit(c) || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
}

static bool is_unreserved(unsigned char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || is_digit(c)
      || c == '-' || c == '.' || c == '_' || c == '~';
}

static bool is_sub_delim(unsigned char c) {
  return c != '\0' && strchr("!$&'()*+,;=", c) != NULL;
}

/** IPv4address: four dec-octets, none with a leading zero (section 3.2.2). */
static bool is_ipv4(const char * s, size_t n) {
  size_t i = 0;

  for (int part = 0; part < 4; part++) {
    unsigned value = 0;
    size_t digits = 0;

    if (part > 0) {
      if (i >= n || s[i] != '.') {
        return false;
      }
      i++;
    }
    while (i < n && is_digit((unsigned char)s[i]) && digits < 3) {
      value = value * 10 + (unsigned)(s[i] - '0');
      digits++;
      i++;
    }
    if (digits == 0 || value > 255 || (digits > 1 && s[i - digits] == '0')) {
      return false;
    }
  }
  return i == n;
}

/**
 * IPv6address (section 3.2.2): eight 16-bit groups, or fewer with one "::"
 * standing for the rest, the last two writable as an IPv4address. No zone
 * identifier: RFC 3986 has none.
 */
static bool is_ipv6(const char * s, size_t n) {
  size_t i = 0;
  unsigned groups = 0;
  bool elided = false;

  if (n >= 2 && s[0] == ':' && s[1] == ':') {
    elided = true;
    i = 2;
  }
  while (i < n) {
    size_t start = i;

    while (i < n && is_hexdig((unsigned char)s[i])) {
      i++;
    }
    if (i < n && s[i] == '.') {
      // ls32 as an IPv4address: it ends the address.
      if (!is_ipv4(s + start, n - start)) {
        return false;
      }
      groups += 2;
      i = n;
      break;
    }
    if (i == start || i - start > 4) {
      return false;
    }
    groups++;
    if (i == n) {
      break;
    }
    if (s[i] != ':') {
      return false;
    }
    i++;
    if (i < n && s[i] == ':') {
      if (elided) {
        return false;
      }
      elided = true;
      i++;
    } else if (i == n) {
      return false;  // a single trailing colon
    }
  }
  return elided ? groups <= 7 : groups == 8;
}

/** IPvFuture: "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" ). */
static bool is_ipv_future(const char * s, size_t n) {
  size_t i = 1;

  if (n < 1 || (s[0] != 'v' && s[0] != 'V')) {
    return false;
  }
  while (i < n && is_hexdig((unsigned char)s[i])) {
    i++;
  }
  if (i == 1 || i >= n || s[i] != '.') {
    return false;
  }
  i++;
  if (i == n) {
    return false;
  }
  for (; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (!is_unreserved(c) && !is_sub_delim(c) && c != ':') {
      return false;
    }
  }
  return true;
}

/** reg-name: *( unreserved / pct-encoded / sub-delims ), so it may be empty. */
static bool is_reg_name(const char * s, size_t n) {
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c == '%') {
      if (n - i < 3 || !is_hexdig((unsigned char)s[i + 1])
          || !is_hexdig((unsigned char)s[i + 2])) {
        return false;
      }
      i += 2;
    } else if (!is_unreserved(c) && !is_sub_delim(c)) {
      return false;
    }
  }
  return true;
}

GHTTP_Result ghttp_authority_parse(
    const char * text, size_t length, GHTTP_Authority * out) {
  GHTTP_Authority a;
  size_t rest;

  if ((text == NULL && length != 0) || out == NULL) {
    return GHTTP_ERR_INVALID;
  }
  if (text == NULL) {
    text = "";
  }
  memset(&a, 0, sizeof a);
  if (length > 0 && text[0] == '[') {
    const char * close = memchr(text, ']', length);
    if (close == NULL) {
      return GHTTP_ERR_CORRUPT;
    }
    a.host = text + 1;
    a.host_len = (size_t)(close - text) - 1;
    if (is_ipv6(a.host, a.host_len)) {
      a.host_kind = GHTTP_HOST_IPV6;
    } else if (is_ipv_future(a.host, a.host_len)) {
      a.host_kind = GHTTP_HOST_IPVFUTURE;
    } else {
      return GHTTP_ERR_CORRUPT;
    }
    rest = a.host_len + 2;
  } else {
    // Neither IPv4address nor reg-name holds a colon.
    const char * colon = length ? memchr(text, ':', length) : NULL;
    a.host = text;
    a.host_len = colon ? (size_t)(colon - text) : length;
    // First match wins (section 3.2.2): what is an IPv4address is one, and
    // everything else of these characters is a name.
    if (is_ipv4(a.host, a.host_len)) {
      a.host_kind = GHTTP_HOST_IPV4;
    } else if (is_reg_name(a.host, a.host_len)) {
      a.host_kind = GHTTP_HOST_REG_NAME;
    } else {
      return GHTTP_ERR_CORRUPT;
    }
    rest = a.host_len;
  }
  if (rest < length) {
    uint32_t port = 0;

    if (text[rest] != ':') {
      return GHTTP_ERR_CORRUPT;
    }
    for (size_t i = rest + 1; i < length; i++) {
      if (!is_digit((unsigned char)text[i])) {
        return GHTTP_ERR_CORRUPT;
      }
      port = port * 10 + (uint32_t)(text[i] - '0');
      if (port > UINT16_MAX) {
        return GHTTP_ERR_CORRUPT;
      }
      // An empty port is no port (RFC 9110 section 4.2.3), so it is only a
      // digit that says there is one.
      a.has_port = true;
    }
    a.port = (uint16_t)port;
  }
  *out = a;
  return GHTTP_OK;
}
