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
 * What the HTTP/2 connection (h2conn.c) and the message layer (h2msg.c) share.
 *
 * The message layer is where RFC 9113 section 8 lives: pseudo-header fields,
 * field validity, connection-specific fields, and the mapping between a
 * decoded header list and the version-neutral GHTTP_Request, GHTTP_Response and
 * GHTTP_Headers. It knows nothing about frames or streams, so that a later
 * HTTP/3 connection (whose message rules are the same ones) can use it.
 */

#ifndef GHOTI_IO_GHTTP_SRC_HTTP_H2_INTERNAL_H
#define GHOTI_IO_GHTTP_SRC_HTTP_H2_INTERNAL_H

#include <ghoti.io/http/macros.h>
#include <ghoti.io/http/allocator.h>
#include <ghoti.io/http/core.h>
#include <ghoti.io/http/h2conn.h>
#include <ghoti.io/http/headers.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What reading a header section learned beyond the message it filled in. */
typedef struct GHTTP_H2MsgInfo {
  const char * scheme;     ///< The :scheme, into the list; NULL if absent.
  const char * authority;  ///< The :authority, likewise.
  const char * protocol;   ///< The :protocol of an Extended CONNECT, likewise.
  bool connect;            ///< A CONNECT request.
  bool has_length;         ///< A Content-Length was present and valid.
  uint64_t length;
  int status;              ///< A response's :status.
} GHTTP_H2MsgInfo;

/**
 * Check a decoded request header list against RFC 9113 sections 8.2 and 8.3.1
 * and 8.5, and fill @p req and its headers. GHTTP_ERR_CORRUPT means the
 * request is malformed (section 8.1.1: a stream error); GHTTP_ERR_OOM.
 * @p req is cleared first. The list is not changed.
 *
 * A `:protocol` (RFC 8441 section 4) is malformed unless @p allow_protocol,
 * and then only on a CONNECT that also has :scheme, :path and :authority;
 * GHTTP_ERR_LIMIT if it is longer than @p max_protocol_bytes. The request
 * then carries it (ghttp_request_protocol()) and its target is the :path.
 */
GHTTP_Result ghttp_h2msg_read_request(const GHTTP_Allocator * alloc,
    const GHTTP_Headers * list, GHTTP_Request * req, GHTTP_H2MsgInfo * info,
    bool allow_protocol, size_t max_protocol_bytes);

/** The same for a response (sections 8.2 and 8.3.2). 101 is malformed. */
GHTTP_Result ghttp_h2msg_read_response(const GHTTP_Allocator * alloc,
    const GHTTP_Headers * list, GHTTP_Response * resp, GHTTP_H2MsgInfo * info);

/** The same for a trailer section: no pseudo-header fields, no framing fields. @p out is cleared first. */
GHTTP_Result ghttp_h2msg_read_trailers(const GHTTP_Allocator * alloc,
    const GHTTP_Headers * list, GHTTP_Headers * out);

/**
 * Build the header list to send for a request: pseudo-header fields first,
 * then the fields in lower case. GHTTP_ERR_INVALID for what cannot be sent.
 * @p list is cleared first.
 */
GHTTP_Result ghttp_h2msg_build_request(const GHTTP_Allocator * alloc,
    const GHTTP_Request * request, const char * scheme, GHTTP_Headers * list,
    bool * connect);

GHTTP_Result ghttp_h2msg_build_response(const GHTTP_Allocator * alloc,
    const GHTTP_Response * response, GHTTP_Headers * list, int * status);

GHTTP_Result ghttp_h2msg_build_trailers(const GHTTP_Allocator * alloc,
    const GHTTP_Headers * trailers, GHTTP_Headers * list);

/** The measure of RFC 9113 section 6.5.2: name + value + 32 per field. */
size_t ghttp_h2msg_list_size(const GHTTP_Headers * list);

/** A response with this status has no content (RFC 9110 section 6.4.1): 1xx, 204, 304. */
bool ghttp_h2msg_status_has_no_content(int status);

/**
 * The receive side of flow control at one level, for the tests and the
 * fuzzer's invariant: while nothing has failed, window + unreturned + held is
 * configured, at the connection and at every stream the peer has not ended.
 * Credit is never lost and never given twice.
 */
typedef struct GHTTP_H2RecvAccounting {
  int64_t window;       ///< The receive window the peer sees.
  uint64_t unreturned;  ///< Credit given back by the application, not yet sent.
  uint64_t held;        ///< Received and not yet given back (manual flow control).
  uint64_t configured;  ///< What the three add up to.
} GHTTP_H2RecvAccounting;

/**
 * Fill @p out for the connection (@p stream_id 0) or for an active stream the
 * peer has not ended. False for anything else.
 */
bool ghttp_h2_conn_recv_accounting(const GHTTP_H2Conn * conn,
    uint32_t stream_id, GHTTP_H2RecvAccounting * out);

/**
 * Read the whole record of the streams and check that its parts agree, for the
 * tests and the fuzzer's invariant: the walk that no frame may cost, made here
 * as the oracle for the numbers kept in its place.
 *
 * @param[out] open The open streams, counted one at a time. On true it is what
 *   ghttp_h2_conn_stream_count() says, and what the stream limits compare.
 * @return false if an open stream's record is not where it is looked for, if
 *   an even identifier (a push, which nothing here opens) is open, or if a
 *   count kept is not the number of what it counts.
 */
bool ghttp_h2_conn_streams_consistent(
    const GHTTP_H2Conn * conn, size_t * open);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHTTP_SRC_HTTP_H2_INTERNAL_H
