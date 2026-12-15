/**
 * @file
 *
 * An allocator that counts the bytes it has handed out and not taken back, and
 * the most it ever held at once, so that a test can say how much memory a
 * state costs and when it is given back.
 *
 * Each block carries its size ahead of it. Unlike failing_allocator.h it never
 * refuses.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GHTTP_TEST_TRACKING_ALLOCATOR_H
#define GHOTI_IO_GHTTP_TEST_TRACKING_ALLOCATOR_H

#include <cstddef>
#include <cstdlib>
#include <cstring>

#include <ghoti.io/http/allocator.h>

namespace ghttptest {

class TrackingAllocator {
public:
  TrackingAllocator() {
    allocator_.ctx = this;
    allocator_.malloc_fn = &TrackingAllocator::malloc_cb;
    allocator_.calloc_fn = &TrackingAllocator::calloc_cb;
    allocator_.realloc_fn = &TrackingAllocator::realloc_cb;
    allocator_.free_fn = &TrackingAllocator::free_cb;
  }
  TrackingAllocator(const TrackingAllocator &) = delete;
  TrackingAllocator & operator=(const TrackingAllocator &) = delete;

  const GHTTP_Allocator * get() const { return &allocator_; }

  /** Bytes requested and not yet freed. */
  size_t live_bytes() const { return live_; }
  /** The most live_bytes() has been since construction or reset_peak(). */
  size_t peak_bytes() const { return peak_; }
  /** Blocks not yet freed. */
  size_t live_blocks() const { return blocks_; }
  /** Start measuring the peak from what is held now. */
  void reset_peak() { peak_ = live_; }

private:
  static constexpr size_t kHeader = 16;

  static unsigned char * base(void * p) { return static_cast<unsigned char *>(p) - kHeader; }
  static size_t size_of(void * p) {
    size_t n;
    std::memcpy(&n, base(p), sizeof(n));
    return n;
  }
  void * wrap(void * raw, size_t size) {
    if (!raw) return nullptr;
    std::memcpy(raw, &size, sizeof(size));
    live_ += size;
    blocks_++;
    if (live_ > peak_) peak_ = live_;
    return static_cast<unsigned char *>(raw) + kHeader;
  }

  static void * malloc_cb(void * ctx, size_t size) {
    auto * self = static_cast<TrackingAllocator *>(ctx);
    return self->wrap(std::malloc(kHeader + size), size);
  }
  static void * calloc_cb(void * ctx, size_t nitems, size_t size) {
    auto * self = static_cast<TrackingAllocator *>(ctx);
    if (nitems && size > static_cast<size_t>(-1) / nitems) return nullptr;
    size_t total = nitems * size;
    return self->wrap(std::calloc(1, kHeader + total), total);
  }
  static void * realloc_cb(void * ctx, void * ptr, size_t size) {
    auto * self = static_cast<TrackingAllocator *>(ctx);
    if (!ptr) return malloc_cb(ctx, size);
    size_t old = size_of(ptr);
    // The bigger block exists alongside the smaller one for the moment of the
    // copy, which is what a peak should count.
    void * raw = std::malloc(kHeader + size);
    if (!raw) return nullptr;
    std::memcpy(static_cast<unsigned char *>(raw) + kHeader, ptr, old < size ? old : size);
    void * q = self->wrap(raw, size);
    free_cb(ctx, ptr);
    return q;
  }
  static void free_cb(void * ctx, void * ptr) {
    auto * self = static_cast<TrackingAllocator *>(ctx);
    if (!ptr) return;
    self->live_ -= size_of(ptr);
    self->blocks_--;
    std::free(base(ptr));
  }

  GHTTP_Allocator allocator_{};
  size_t live_ = 0;
  size_t peak_ = 0;
  size_t blocks_ = 0;
};

} // namespace ghttptest

#endif // GHOTI_IO_GHTTP_TEST_TRACKING_ALLOCATOR_H
