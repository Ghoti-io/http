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
 * Umbrella header for the Ghoti.io HTTP library.
 */

#ifndef GHOTI_IO_GHTTP_HTTP_H
#define GHOTI_IO_GHTTP_HTTP_H

#include <ghoti.io/http/allocator.h>
#include <ghoti.io/http/buffer.h>
#include <ghoti.io/http/core.h>
#include <ghoti.io/http/h2conn.h>
#include <ghoti.io/http/h2frame.h>
#include <ghoti.io/http/headers.h>
#include <ghoti.io/http/hpack.h>
#include <ghoti.io/http/libver.h>
#include <ghoti.io/http/macros.h>
#include <ghoti.io/http/parser.h>
#include <ghoti.io/http/rate.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>
#include <ghoti.io/http/rules.h>
#include <ghoti.io/http/writer.h>
#include <ghoti.io/http/ws_conn.h>
#include <ghoti.io/http/ws_deflate.h>
#include <ghoti.io/http/ws_frame.h>
#include <ghoti.io/http/ws_h2.h>
#include <ghoti.io/http/ws_handshake.h>
#include <ghoti.io/http/ws_session.h>

#endif // GHOTI_IO_GHTTP_HTTP_H
