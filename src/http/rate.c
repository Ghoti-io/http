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
 * The rate window and the stall clock; see rate.h.
 */

#include <ghoti.io/http/macros.h>

#include <ghoti.io/http/rate.h>

uint64_t ghttp_rate_add_sat(uint64_t a, uint64_t b) {
  return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

void ghttp_rate_start(GHTTP_Rate * r, uint64_t now, uint32_t grace_ms) {
  r->last = now;
  r->grace_end = ghttp_rate_add_sat(now, grace_ms);
  r->win_start = r->grace_end;
  r->win_bytes = 0;
  r->failed = 0;
}

void ghttp_rate_restart(GHTTP_Rate * r, uint64_t now) {
  r->last = now;
  r->win_start = now > r->grace_end ? now : r->grace_end;
  r->win_bytes = 0;
  r->failed = 0;
}

void ghttp_rate_set_grace(GHTTP_Rate * r, uint64_t now, uint32_t grace_ms) {
  r->grace_end = ghttp_rate_add_sat(now, grace_ms);
}

void ghttp_rate_open_window(GHTTP_Rate * r, uint64_t now) {
  r->last = now;
  r->win_start = now > r->grace_end ? now : r->grace_end;
  r->win_bytes = 0;
}

void ghttp_rate_roll(GHTTP_Rate * r, uint64_t now, uint32_t window_ms,
    uint32_t min_bytes_per_second) {
  if (window_ms == 0) {
    return;
  }
  if (min_bytes_per_second == 0 && now >= ghttp_rate_add_sat(r->win_start, window_ms)) {
    // No window can fail, so those that have passed need not be walked through.
    r->win_start += (now - r->win_start) / window_ms * window_ms;
    r->win_bytes = 0;
    return;
  }
  while (now >= ghttp_rate_add_sat(r->win_start, window_ms)) {
    if (r->win_bytes * 1000u < (uint64_t)min_bytes_per_second * window_ms) {
      r->failed = 1;
      break;
    }
    r->win_start += window_ms;
    r->win_bytes = 0;
  }
}

void ghttp_rate_progress(GHTTP_Rate * r, uint64_t now, uint64_t n) {
  r->last = now;
  if (now >= r->win_start) {
    r->win_bytes += n;
  }
}

uint64_t ghttp_rate_stall_at(const GHTTP_Rate * r, uint32_t stall_ms) {
  return ghttp_rate_add_sat(r->last, stall_ms);
}

uint64_t ghttp_rate_window_end(const GHTTP_Rate * r, uint32_t window_ms) {
  return ghttp_rate_add_sat(r->win_start, window_ms);
}
