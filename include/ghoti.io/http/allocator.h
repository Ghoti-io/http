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
 * @file allocator.h
 *
 * Allocator abstraction for the Ghoti.io HTTP library.
 *
 * This is cutil's @ref GCU_Allocator under a local name, the same arrangement
 * the compress and image libraries use. One definition across the suite means
 * an allocator written for any of them works with all of them, rather than
 * needing a near-identical copy per library.
 *
 * ### What the library received, and where it is kept
 *
 * Octets received, what was decoded from them (unmasked, decompressed, a
 * field's value), and octets given to be sent are kept in blocks from the
 * allocator an object was created with, and nowhere else once a call has
 * returned. A call that works on some of them in an array of its own on the
 * stack overwrites the octets it used before it returns, whether it succeeds
 * or fails. So an allocator that overwrites a block before it releases or
 * moves it leaves nothing behind once the objects have been destroyed.
 *
 * Until then a block may hold octets of a message that has ended: storage that
 * is reused (a buffer, a decoder's scratch, a dynamic table) is not cleared in
 * between, and reaches the allocator when it grows, is trimmed, or its object
 * is destroyed. Processor registers are outside this, and so is what the
 * system saves of them: at a signal, at a context switch, or in the dynamic
 * linker, which saves the vector registers on the stack the first time a
 * function of another library is called (not when the program binds them all
 * at its start: `-z now`, or `LD_BIND_NOW`). So is every copy the caller makes.
 */

#ifndef GHOTI_IO_GHTTP_ALLOCATOR_H
#define GHOTI_IO_GHTTP_ALLOCATOR_H

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/macros.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Allocator interface used by the library.
 *
 * All function pointers must be non-NULL. Each receives the `ctx` pointer from
 * the struct as its first argument.
 *
 * Two requirements beyond the C library equivalents: `calloc_fn` must treat
 * overflow of `nitems * size` as an allocation failure and return NULL rather
 * than allocating a truncated block, and a zero-size request should return a
 * usable non-NULL pointer, so that NULL always means failure.
 */
typedef GCU_Allocator GHTTP_Allocator;

/**
 * @brief Get the default allocator (stdlib-backed).
 *
 * @return Pointer to a process-global allocator instance.
 */
GHTTP_API const GHTTP_Allocator * ghttp_allocator_default(void);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHTTP_ALLOCATOR_H
